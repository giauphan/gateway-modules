//! Module Proxy Connection & 1-Click Tool Setup Card for the Proxy Guard Dashboard.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

use super::options::{render_quick_select, QuickSelectSpec};

/// View model passed to [`render_module_proxy_section`].
pub(super) struct ModuleProxyView<'a> {
    pub mp_host: &'a str,
    pub mp_port: u16,
    pub listener_port: u16,
    pub mp_server: &'a str,
    pub mp_status_badge: &'a str,
    pub behind_cloudflare: bool,
    pub password_required: bool,
    pub client_allowlist_csv: &'a str,
    pub resi_allowed_providers_csv: &'a str,
    pub max_concurrent_per_proxy: usize,
    pub filter_items: &'a [String],
}

/// Renders the `#module-proxy` dashboard section with copyable 4-field credentials
/// (`Protocol`, `Server address`, `Port`, `Account`, `Password`), live probe button, and
/// 1-click connection setup tabs for browser/scraper/4-field proxy tools.
pub(super) fn render_module_proxy_section(view: &ModuleProxyView<'_>) -> String {
    let mp_host = view.mp_host;
    let mp_port = view.mp_port;
    let listener_port = view.listener_port;
    let mp_server = view.mp_server;
    let mp_status_badge = view.mp_status_badge;
    let client_allowlist_csv = view.client_allowlist_csv;
    let resi_allowed_providers_csv = view.resi_allowed_providers_csv;
    let max_concurrent_per_proxy = view.max_concurrent_per_proxy;
    let cf_notice = if view.behind_cloudflare {
        format!(
            r#"<div style="padding:8px 12px;border-radius:6px;margin-bottom:10px;font-size:12px;background:rgba(210,153,34,0.12);border:1px solid rgba(210,153,34,0.4);color:#e3b341;">⚠️ Cloudflare CDN blocks raw TCP proxy port <code>{mp_port}</code> on proxied domains. Use <strong>Direct Origin IP</strong> (<code>{mp_host}:{mp_port}</code> with TCP/{mp_port} open in firewall), <strong>127.0.0.1:{mp_port}</strong> on the same server, or an <strong>SSH Tunnel</strong>.</div>"#
        )
    } else {
        String::new()
    };
    let (auth_badge, pw_preview) = if view.password_required {
        (
            "<span class='badge ok'>🔒 Password Protected</span>",
            "<PROXY_PASSWORD>",
        )
    } else {
        ("<span class='badge warn'>⚠️ Open (No Password)</span>", "x")
    };
    let filter_pool_html = render_quick_select(
        &QuickSelectSpec {
            select_id: "mpFilterPoolSelect",
            aria_label: "Module proxy pool or tag filter",
            empty_label: "Pool / Tag: All (Auto)",
            select_style: "flex:1;min-width:170px;",
            input_id: "mpFilterPool",
            input_placeholder: "Custom pool / tag...",
            input_style: "flex:1;min-width:140px;",
            callback_js: Some("onModuleFilterInput"),
        },
        view.filter_items,
    );
    format!(
        r##"  <section id="module-proxy" class="form-box">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:10px;">
      <div>
        <h3 style="margin:0;">🔌 Module Proxy Connection &amp; Tool Setup</h3>
        <div class="muted" style="font-size:12px;">Port <code>{mp_port}</code> natively accepts both <strong>HTTP/HTTPS CONNECT</strong> and <strong>SOCKS5 (RFC 1928/1929)</strong> flows. Select <code>http</code> or <code>socks5</code> and click a tool below.</div>
      </div>
      <div class="row-flex" style="gap:8px;">
        <select id="mpTestScheme" aria-label="Module proxy test scheme" style="width:auto;padding:4px 8px;font-size:12px;">
          <option value="https">HTTPS Test</option>
          <option value="http">HTTP Test</option>
        </select>
        <button class="btn btn-sm" type="button" onclick="testModuleProxyConnection(this)">🧪 Test Module Proxy</button>
        {auth_badge}
        {mp_status_badge}
      </div>
    </div>
    {cf_notice}
    <div class="row-flex" style="margin-bottom:10px;gap:6px;">
      <span class="muted" style="font-size:12px;">Target:</span>
      <button class="btn btn-sm host-mode-btn active" data-host-mode="origin" type="button" onclick="setModuleHostMode('origin')">🎯 Direct Origin ({mp_host})</button>
      <button class="btn btn-secondary btn-sm host-mode-btn" data-host-mode="local" type="button" onclick="setModuleHostMode('local')">🏠 Same Server / Tunnel (127.0.0.1)</button>
      <button class="btn btn-secondary btn-sm" type="button" onclick="copySshTunnel()">🔐 Copy SSH Tunnel</button>
    </div>
    <div id="moduleProxyTestResult" style="display:none;padding:8px 12px;border-radius:6px;margin-bottom:10px;font-size:12px;border:1px solid var(--border);"></div>
    <div class="row-flex" style="margin-bottom:10px;align-items:flex-end;">
      <div style="flex:0 0 115px;min-width:105px;">
        <label class="muted" style="font-size:12px;display:block;margin-bottom:4px;">Protocol</label>
        <select id="mpProtocol" aria-label="Module proxy protocol" onchange="updateModuleProxyPreview()" style="font-family:monospace;">
          <option value="http" selected>http</option>
          <option value="socks5">socks5</option>
        </select>
      </div>
      <div style="flex:2;min-width:190px;">
        <label class="muted" style="font-size:12px;display:block;margin-bottom:4px;">Server address</label>
        <div class="row-flex" style="gap:6px;">
          <input type="text" id="mpServerHost" value="{mp_host}" data-origin-host="{mp_host}" readonly style="font-family:monospace;">
          <button class="btn btn-secondary btn-sm" type="button" onclick="copyField('mpServerHost', 'Server address')">Copy</button>
        </div>
      </div>
      <div style="flex:1;min-width:150px;">
        <label class="muted" style="font-size:12px;display:block;margin-bottom:4px;">Port (0 disables)</label>
        <div class="row-flex" style="gap:6px;">
          <input type="number" id="mpPort" value="{listener_port}" min="0" max="65535" oninput="updateModuleProxyPreview()" style="font-family:monospace;">
          <button class="btn btn-sm" type="button" onclick="saveModuleProxyPort()">Save</button>
        </div>
      </div>
      <div style="flex:2;min-width:210px;">
        <label class="muted" style="font-size:12px;display:block;margin-bottom:4px;">Account</label>
        <div class="row-flex" style="gap:6px;">
          <input type="text" id="mpAccount" value="auto" readonly style="font-family:monospace;">
          <button class="btn btn-secondary btn-sm" type="button" onclick="copyField('mpAccount', 'Account')">Copy</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="resetModuleProxyAccount()" title="Reset to auto pool rotation">Auto</button>
        </div>
      </div>
      <div style="flex:1;min-width:160px;">
        <label class="muted" style="font-size:12px;display:block;margin-bottom:4px;">Password</label>
        <div class="row-flex" style="gap:6px;">
          <input type="text" id="mpPassword" value="{pw_preview}" oninput="updateModuleProxyPreview()" style="font-family:monospace;">
          <button class="btn btn-secondary btn-sm" type="button" onclick="copyField('mpPassword', 'Password')">Copy</button>
        </div>
      </div>
    </div>
    <div class="row-flex" style="align-items:center;margin-bottom:10px;">
      {filter_pool_html}
      <input type="text" id="mpFilterCountry" placeholder="Country (e.g. US)" oninput="onModuleFilterInput('country')" title="Fixed ISO country (excludes region-only proxies)" style="max-width:125px;">
      <select id="mpFilterRegion" aria-label="Module proxy region filter" onchange="onModuleFilterInput('region')" title="Macro-region filter (no fixed country; allows region-only gateways)" style="width:auto;min-width:140px;">
        <option value="">Region: All</option>
        <option value="NA">🌐 NA (North America)</option>
        <option value="EU">🌐 EU (Europe)</option>
        <option value="AS">🌐 AS (Asia-Pacific)</option>
        <option value="SA">🌐 SA (South America)</option>
        <option value="OC">🌐 OC (Oceania)</option>
        <option value="AF">🌐 AF (Africa)</option>
        <option value="ME">🌐 ME (Middle East)</option>
      </select>
      <input type="text" id="mpFilterSession" placeholder="Session ID (e.g. worker1)" oninput="onModuleFilterInput()" style="flex:1;min-width:130px;">
      <input type="text" id="mpFilterProvider" placeholder="Provider (e.g. muse, domain)" oninput="onModuleFilterInput()" style="flex:1;min-width:140px;">
      <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:5px;white-space:nowrap;cursor:pointer;" title="Prefer clean static_ip (Surfshark/ISP) first, then overflow to Residential Round-Robin">
        <input type="checkbox" id="mpDynamicClean" onchange="onModuleFilterInput('dynamic_clean')"> ✨ Dynamic Clean
      </label>
      <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:5px;white-space:nowrap;cursor:pointer;" title="Force strict Round-Robin rotation per request instead of keeping a sticky/leased proxy">
        <input type="checkbox" id="mpRoundRobin" onchange="onModuleFilterInput('round_robin')"> 🔄 Round-Robin
      </label>
      <input type="password" id="mpNewPassword" placeholder="Set public proxy password" style="flex:1;min-width:165px;">
      <button class="btn btn-sm" type="button" onclick="saveModuleProxyPassword(false)">🔒 Set Password</button>
      <button class="btn btn-secondary btn-sm" type="button" onclick="saveModuleProxyPassword(true)">Clear</button>
    </div>
    <div class="row-flex" style="align-items:center;margin-bottom:10px;">
      <label class="muted" for="mpClientAllowlist" style="font-size:12px;white-space:nowrap;">🛡️ Client IP Allowlist:</label>
      <input type="text" id="mpClientAllowlist" value="{client_allowlist_csv}" placeholder="Allowlist IPs/CIDRs (blank = allow all, e.g. 127.0.0.1, 10.0.0.0/8)" style="flex:2;min-width:240px;font-family:monospace;font-size:12px;">
      <button class="btn btn-sm" type="button" onclick="saveClientAllowlist()">Save</button>
      <label class="muted" for="mpMaxConcurrent" style="font-size:12px;white-space:nowrap;">⚖️ Max / Proxy:</label>
      <input type="number" id="mpMaxConcurrent" value="{max_concurrent_per_proxy}" min="0" max="1024" title="0 = unlimited" style="max-width:90px;font-family:monospace;font-size:12px;">
      <button class="btn btn-sm" type="button" onclick="saveMaxConcurrentPerProxy()">Save</button>
    </div>
    <div class="row-flex" style="align-items:center;margin-bottom:10px;">
      <label class="muted" for="mpResiAllowedProviders" style="font-size:12px;white-space:nowrap;">🏠 RESI Allowed Providers:</label>
      <input type="text" id="mpResiAllowedProviders" value="{resi_allowed_providers_csv}" placeholder="Fixed providers for RESI (blank = allow all, e.g. meta, domain, muse)" style="flex:2;min-width:260px;font-family:monospace;font-size:12px;">
      <button class="btn btn-sm" type="button" onclick="saveResiAllowedProviders(false)">Save</button>
      <button class="btn btn-secondary btn-sm" type="button" onclick="saveResiAllowedProviders(true)">Allow All</button>
    </div>
    <div class="row-flex" style="align-items:center;margin-bottom:12px;">
      <input type="text" id="mpFullUrl" value="http://auto:{pw_preview}@{mp_host}:{mp_port}" readonly style="flex:1;min-width:260px;font-family:monospace;font-size:12px;">
      <button class="btn btn-secondary btn-sm" type="button" onclick="copyField('mpFullUrl', 'Module Proxy URL')">Copy URL</button>
      <span class="muted" style="font-size:11px;">Server: <code>{mp_server}</code></span>
    </div>
    <div style="border-top:1px solid var(--border);padding-top:12px;">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
        <strong style="font-size:13px;color:var(--title);">⚡ Click Tool to Setup &amp; Copy Connection</strong>
        <div class="row-flex" style="gap:6px;">
          <button class="btn btn-sm tool-tab active" data-tool="4field" type="button" onclick="selectToolSetup('4field', true)">4-Field Apps</button>
          <button class="btn btn-secondary btn-sm tool-tab" data-tool="playwright_ts" type="button" onclick="selectToolSetup('playwright_ts', true)">Playwright TS</button>
          <button class="btn btn-secondary btn-sm tool-tab" data-tool="playwright_py" type="button" onclick="selectToolSetup('playwright_py', true)">Playwright Py</button>
          <button class="btn btn-secondary btn-sm tool-tab" data-tool="puppeteer" type="button" onclick="selectToolSetup('puppeteer', true)">Puppeteer</button>
          <button class="btn btn-secondary btn-sm tool-tab" data-tool="camoufox" type="button" onclick="selectToolSetup('camoufox', true)">Camoufox</button>
          <button class="btn btn-secondary btn-sm tool-tab" data-tool="python_http" type="button" onclick="selectToolSetup('python_http', true)">requests / httpx</button>
          <button class="btn btn-secondary btn-sm tool-tab" data-tool="curl" type="button" onclick="selectToolSetup('curl', true)">cURL &amp; Env</button>
        </div>
      </div>
      <div class="row-flex" style="align-items:flex-start;">
        <textarea id="mpToolSnippet" readonly style="flex:1;min-height:84px;margin-bottom:0;font-size:12px;"></textarea>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <button class="btn btn-sm" type="button" onclick="copyField('mpToolSnippet', 'Tool Setup')">📋 Copy Setup</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="copyModuleProxyJson()">Copy JSON</button>
        </div>
      </div>
    </div>
  </section>"##
    )
}
