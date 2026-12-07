//! Interactive HTML Dashboard for Proxy Guard & Upstream Proxy Pool.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

mod charts;
mod module_proxy;
mod routing;
mod scripts;
mod scripts_bulk;
mod scripts_module_proxy;
mod styles;
mod tables;

use crate::domain::{DefaultRoute, ProxyRotationStrategy};
use crate::ports::{MetricsPort, ProxyPoolManagementPort, RuleManagementPort};
use crate::service::ProxyGuardService;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};
use tables::{render_log_rows, render_proxy_rows};

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(super) fn default_route_label(route: &DefaultRoute) -> String {
    match route {
        DefaultRoute::ForwardUpstream => "Forward Upstream".to_string(),
        DefaultRoute::Direct => "Direct Bypass".to_string(),
        DefaultRoute::Pool(name) => format!("Pool: {name}"),
    }
}

pub fn render_dashboard_html(service: &ProxyGuardService) -> String {
    render_dashboard_html_with_context(service, None, false)
}

pub fn render_dashboard_html_with_host(
    service: &ProxyGuardService,
    request_host: Option<&str>,
) -> String {
    render_dashboard_html_with_context(service, request_host, false)
}

pub fn render_dashboard_html_with_context(
    service: &ProxyGuardService,
    request_host: Option<&str>,
    behind_cloudflare: bool,
) -> String {
    service.reload_live_state();
    let now_secs = current_epoch_secs();
    let metrics = service.get_metrics();
    let proxies = service.list_proxies();
    let strategy = service.get_strategy();
    let default_route = service.get_default_route();
    let rules = service.get_rules();
    let listener_port = service.get_proxy_listener_port();
    let detected_ip = service.get_detected_public_ip();
    let (mp_host_raw, mp_port, mp_server_raw) = crate::handlers::resolve_module_proxy_endpoint(
        request_host,
        listener_port,
        detected_ip.as_deref(),
        behind_cloudflare,
    );
    let mp_host = html_escape(&mp_host_raw);
    let mp_server = html_escape(&mp_server_raw);
    let password_required = service.get_proxy_auth_password().is_some();
    let mp_status_badge = if listener_port > 0 {
        "<span class='badge ok'>Active</span>"
    } else {
        "<span class='badge warn'>Disabled (Port 0)</span>"
    };

    let strat_str = match strategy {
        ProxyRotationStrategy::RoundRobin => "Round-Robin",
        ProxyRotationStrategy::StickySession => "Sticky 10m (Auto-Rotate)",
        ProxyRotationStrategy::LowestFailures => "Lowest Failures",
        ProxyRotationStrategy::Random => "Random",
    };

    let default_route_str = html_escape(&default_route_label(&default_route));
    let is_direct_default = matches!(default_route, DefaultRoute::Direct);
    let is_upstream_default = matches!(default_route, DefaultRoute::ForwardUpstream);

    let total_reqs = metrics.total_requests;
    let blocked_reqs = metrics.blocked_requests;
    let reduction_pct = if total_reqs > 0 {
        (blocked_reqs as f64 / total_reqs as f64) * 100.0
    } else {
        0.0
    };

    let mb_saved = (metrics.bytes_saved as f64) / 1_048_576.0;
    let mb_upstream = (metrics.upstream_bytes_used as f64) / 1_048_576.0;
    let gb_saved = (metrics.bytes_saved as f64) / 1_073_741_824.0;
    let gb_upstream = (metrics.upstream_bytes_used as f64) / 1_073_741_824.0;
    let total_data_bytes = metrics
        .bytes_saved
        .saturating_add(metrics.upstream_bytes_used);
    let gb_total = (total_data_bytes as f64) / 1_073_741_824.0;
    let data_opt_pct = if total_data_bytes > 0 {
        (metrics.bytes_saved as f64 / total_data_bytes as f64) * 100.0
    } else {
        0.0
    };

    let cost_per_gb = metrics.cost_per_gb_usd;
    let cost_saved = metrics.estimated_cost_saved_usd;
    let total_proxies = proxies.len();
    let quarantined_count = proxies
        .iter()
        .filter(|p| p.is_auth_quarantined(now_secs))
        .count();
    let pool_total_ok: u64 = proxies.iter().map(|p| p.success_count).sum();
    let pool_total_fail: u64 = proxies.iter().map(|p| u64::from(p.failure_count)).sum();

    let charts_html = charts::render_charts_section(&metrics, &proxies, now_secs);
    let module_proxy_html = module_proxy::render_module_proxy_section(
        &mp_host,
        mp_port,
        listener_port,
        &mp_server,
        mp_status_badge,
        behind_cloudflare,
        password_required,
    );
    let proxy_rows = render_proxy_rows(&proxies, now_secs);
    let (logs_count, log_rows) = render_log_rows(service);

    let check = |cond: bool| {
        if cond {
            "<span class='menu-check'>✓</span>"
        } else {
            ""
        }
    };

    let routing_html = routing::render_routing_section(service, &rules, &default_route, cost_per_gb);
    let mut pool_options = String::from("<option value=\"all\">All Pools</option>");
    let unique_pools: BTreeSet<&str> = proxies
        .iter()
        .map(|p| p.pool_name.as_deref().unwrap_or("default"))
        .collect();
    for pool in unique_pools {
        let ep = html_escape(pool);
        pool_options.push_str(&format!("<option value=\"{ep}\">{ep}</option>"));
    }
    let mb_cache_saved = (metrics.cache_bytes_saved as f64) / 1_048_576.0;

    let version = env!("CARGO_PKG_VERSION");
    let storage_label = html_escape(service.storage_backend_label());
    let css = styles::DASHBOARD_CSS;
    let js = format!(
        "{}\n{}\n{}",
        scripts_bulk::BULK_ACTIONS_JS,
        scripts_module_proxy::MODULE_PROXY_JS,
        scripts::DASHBOARD_JS
    );

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Proxy Guard - Multi-Proxy Pool &amp; Traffic Optimizer</title>
<style>{css}</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <h1>🛡️ Proxy Guard Dashboard</h1>
      <span class="ver-pill">v{version}</span>
      <span class="ver-pill" title="Active Persistence Storage">{storage_label}</span>
    </div>
    <nav class="nav-links" aria-label="Dashboard sections">
      <a class="nav-link" href="#overview">Overview</a>
      <a class="nav-link" href="#module-proxy">Module Proxy</a>
      <a class="nav-link" href="#charts">Charts</a>
      <a class="nav-link" href="#proxies">Proxy Pool</a>
      <a class="nav-link" href="#routing">Split Routing</a>
      <a class="nav-link" href="#logs">Live Logs</a>
      <a class="nav-link" href="#add-proxies">Add Proxies</a>
    </nav>
    <div class="toolbar-actions">
      <div class="action-menu" id="actionMenu">
        <button class="btn btn-secondary btn-sm" onclick="toggleActionMenu(event)" aria-haspopup="true">⚡ Actions ▾</button>
        <div class="action-menu-panel" role="menu">
          <div class="menu-section">Rotation Strategy</div>
          <button class="menu-item" onclick="setStrategy('round_robin')"><span>Round-Robin</span>{rr_chk}</button>
          <button class="menu-item" onclick="setStrategy('lowest_failures')"><span>Lowest Failures</span>{lf_chk}</button>
          <button class="menu-item" onclick="setStrategy('sticky_session')"><span>Sticky 10m (Auto-Rotate)</span>{ss_chk}</button>
          <button class="menu-item" onclick="setStrategy('random')"><span>Random</span>{rn_chk}</button>
          <div class="menu-divider"></div>
          <div class="menu-section">Default Split Route</div>
          <button class="menu-item" onclick="setDefaultRoute('forward_upstream')"><span>Forward Upstream</span>{up_chk}</button>
          <button class="menu-item" onclick="setDefaultRoute('direct')"><span>Direct Bypass (0 GB)</span>{dr_chk}</button>
          <div class="menu-divider"></div>
          <div class="menu-section">Dashboard &amp; Data</div>
          <button class="menu-item" onclick="toggleAutoRefresh()"><span>Auto-Refresh</span><span id="autoRefreshState" class="muted">OFF</span></button>
          <button class="menu-item" onclick="exportMetricsJson()"><span>Export Metrics JSON</span><span>↓</span></button>
          <div class="menu-divider"></div>
          <button class="menu-item danger" onclick="resetMetrics()"><span>Reset Cumulative Metrics</span><span>↺</span></button>
          <button class="menu-item danger" onclick="clearLogs()"><span>Clear Request Logs</span><span>✕</span></button>
        </div>
      </div>
      <button class="btn btn-sm" onclick="location.reload()">🔄 Refresh</button>
    </div>
  </div>
</header>

<div class="container">
  <section id="overview" class="grid">
    <div class="card">
      <div class="card-sub" style="margin-top:0;">Active Proxies</div>
      <div class="metric">{total_proxies}</div>
      <div class="card-sub">{quarantined_count} in 407 quarantine &middot; {pool_total_ok} OK / {pool_total_fail} fails</div>
    </div>
    <div class="card">
      <div class="card-sub" style="margin-top:0;">Strategy / Default Route</div>
      <div class="metric" style="font-size:18px;padding-top:4px;">{strat_str}</div>
      <div class="card-sub">Default: {default_route_str}</div>
    </div>
    <div class="card card-green">
      <div class="card-sub" style="margin-top:0;">Request Reduction</div>
      <div class="metric">{reduction_pct:.1}%</div>
      <div class="card-sub">{blocked_reqs} blocked / {total_reqs} total</div>
    </div>
    <div class="card card-green">
      <div class="card-sub" style="margin-top:0;">Data Optimized (GB Saved)</div>
      <div class="metric">{gb_saved:.4} GB</div>
      <div class="card-sub">{mb_saved:.2} MB saved ({data_opt_pct:.1}% of {gb_total:.4} GB)</div>
    </div>
    <div class="card">
      <div class="card-sub" style="margin-top:0;">Upstream Used (GB)</div>
      <div class="metric" style="color:#79c0ff;">{gb_upstream:.4} GB</div>
      <div class="card-sub">{mb_upstream:.2} MB forwarded &middot; {cache_hits} cache hits ({mb_cache_saved:.2} MB)</div>
    </div>
    <div class="card card-green">
      <div class="card-sub" style="margin-top:0;">Cost Saved (USD)</div>
      <div class="metric">${cost_saved:.4}</div>
      <div class="card-sub">@${cost_per_gb:.2} / GB</div>
    </div>
  </section>

  <div class="card" style="margin-bottom:20px;">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:12px;flex-wrap:wrap;">
      <strong style="color:#f0f6fc;">📊 Data Optimization Efficiency</strong>
      <span style="font-size:13px;color:var(--green);font-weight:600;">{data_opt_pct:.1}% Optimized ({gb_saved:.4} GB saved / {gb_total:.4} GB total)</span>
    </div>
    <div class="bar-track" style="height:10px;">
      <div class="bar-seg" style="width:{data_opt_pct:.1}%;background:linear-gradient(90deg,#238636,#3fb950);"></div>
    </div>
  </div>

  {module_proxy_html}

  {charts_html}

  <section id="proxies" class="card card-table">
    <div class="card-header">
      <h3 style="margin:0;">Registered Upstream Proxies</h3>
      <div class="row-flex">
        <input type="text" id="testTargetUrl" value="http://api.ipify.org?format=json" placeholder="Test URL (http://...)" style="width:210px;padding:4px 8px;font-size:12px;">
        <button class="btn btn-sm" onclick="testProxy(null, this)" title="Test next proxy via active rotation strategy">🧪 Test Next</button>
        <button class="btn btn-secondary btn-sm" onclick="testAllProxies(this)" title="Concurrently probe all enabled proxies">🧪 Test All</button>
        <button class="btn btn-secondary btn-sm" onclick="restoreAllProxies()" title="Clear 407 quarantine and failure counters on all proxies">♻️ Restore Unhealthy</button>
        <button id="deleteSelectedProxiesBtn" class="btn btn-sm btn-del" onclick="removeSelectedProxies()" disabled style="display:none;" title="Delete checked proxy records">🗑️ Delete Selected (<span id="selectedProxyCount">0</span>)</button>
        <span class="muted" style="font-size:13px;">Strategy: <strong>{strat_str}</strong></span>
        <select aria-label="Rotation strategy" onchange="setStrategy(this.value)" style="width:auto;padding:4px 8px;font-size:12px;">
          <option value="round_robin" {rr_sel}>Round-Robin</option>
          <option value="lowest_failures" {lf_sel}>Lowest Failures</option>
          <option value="sticky_session" {ss_sel}>Sticky 10m (Auto-Rotate)</option>
          <option value="random" {rn_sel}>Random</option>
        </select>
      </div>
    </div>
    <div class="filter-bar">
      <input type="text" id="proxySearch" oninput="filterProxies()" placeholder="Filter name, host, country, tag..." style="flex:2;min-width:190px;padding:4px 8px;font-size:12px;">
      <select id="proxyPoolFilter" aria-label="Filter by pool" onchange="filterProxies()" style="width:auto;min-width:140px;padding:4px 8px;font-size:12px;">{pool_options}</select>
      <button type="button" class="btn btn-secondary btn-sm filter-chip proxy-status-chip active" onclick="setProxyStatusFilter('all', this)">All</button>
      <button type="button" class="btn btn-secondary btn-sm filter-chip proxy-status-chip" onclick="setProxyStatusFilter('healthy', this)">Healthy</button>
      <button type="button" class="btn btn-secondary btn-sm filter-chip proxy-status-chip" onclick="setProxyStatusFilter('issues', this)">Issues / 407</button>
      <span id="proxyFilterCount" class="muted" style="font-size:12px;margin-left:auto;">{total_proxies} shown</span>
    </div>
    <div id="proxyTestResult" style="display:none;padding:10px 16px;font-size:12px;border-bottom:1px solid #30363d;"></div>
    <table>
      <thead>
        <tr>
          <th style="width:32px;text-align:center;"><input type="checkbox" id="selectAllProxies" aria-label="Select all proxies" onchange="toggleAllProxies(this.checked)" style="width:auto;margin:0;"></th>
          <th>Name</th>
          <th>Pool</th>
          <th>Protocol</th>
          <th>Host:Port</th>
          <th>User</th>
          <th>Country</th>
          <th>Tags</th>
          <th>Success / Fail</th>
          <th>Status</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>{proxy_rows}</tbody>
    </table>
    <div id="editProxyModal" style="display:none;padding:16px;border-top:1px solid var(--border);background:var(--surface-2);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap;">
        <strong style="font-size:14px;color:var(--title);">✏️ Edit Proxy Record</strong>
        <span id="editProxyTargetLabel" class="muted" style="font-size:12px;font-family:monospace;"></span>
      </div>
      <input type="hidden" id="editProxyId">
      <div class="row-flex" style="margin-bottom:8px;">
        <input type="text" id="editProxyName" placeholder="Display name" style="flex:2;min-width:180px;">
        <input type="text" id="editProxyPool" placeholder="Pool (blank = default)" style="flex:1;min-width:140px;">
        <select id="editProxyProtocol" aria-label="Edit proxy protocol" style="max-width:110px;">
          <option value="http">http</option>
          <option value="https">https</option>
          <option value="socks5">socks5</option>
        </select>
        <input type="text" id="editProxyCountry" placeholder="Country (e.g. US)" style="max-width:130px;">
      </div>
      <div class="row-flex" style="margin-bottom:8px;">
        <input type="text" id="editProxyHost" placeholder="Server address" style="flex:2;min-width:190px;">
        <input type="number" id="editProxyPort" min="1" max="65535" placeholder="Port" style="max-width:120px;">
        <input type="text" id="editProxyAccount" placeholder="Account (username)" style="flex:1;min-width:150px;">
        <input type="password" id="editProxyPassword" placeholder="New password (blank keeps current)" style="flex:1;min-width:190px;">
      </div>
      <div class="row-flex" style="align-items:center;justify-content:space-between;">
        <div class="row-flex" style="gap:12px;flex:1;">
          <input type="text" id="editProxyTags" placeholder="Tags (comma-separated, e.g. surfshark, residential)" style="flex:1;min-width:220px;">
          <label class="muted" style="font-size:13px;display:flex;align-items:center;gap:6px;cursor:pointer;">
            <input type="checkbox" id="editProxyEnabled" style="width:auto;margin:0;"> Enabled
          </label>
          <label class="muted" style="font-size:13px;display:flex;align-items:center;gap:6px;cursor:pointer;">
            <input type="checkbox" id="editProxyResetHealth" style="width:auto;margin:0;"> Clear failure/quarantine
          </label>
        </div>
        <div class="row-flex" style="gap:8px;">
          <button class="btn btn-sm" type="button" onclick="submitEditProxy()">Save Changes</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="closeEditProxyModal()">Cancel</button>
        </div>
      </div>
    </div>
  </section>

{routing_html}

  <section id="logs" class="card card-table">
    <div class="card-header">
      <div>
        <h3 style="margin:0;">📋 Live Intercepted Request Logs</h3>
        <div class="card-sub">Audit trail of intercepted requests showing real-time bandwidth reduction (last {logs_count})</div>
      </div>
      <div class="row-flex">
        <input type="text" id="logSearch" oninput="filterLogs()" placeholder="Filter host / IP / action..." style="width:200px;padding:5px 8px;font-size:12px;">
        <button class="btn btn-sm btn-del" onclick="clearLogs()">Clear Logs</button>
      </div>
    </div>
    <div class="filter-bar">
      <button type="button" class="btn btn-secondary btn-sm filter-chip log-action-chip active" onclick="setLogActionFilter('all', this)">All</button>
      <button type="button" class="btn btn-secondary btn-sm filter-chip log-action-chip" onclick="setLogActionFilter('blocked', this)">Blocked</button>
      <button type="button" class="btn btn-secondary btn-sm filter-chip log-action-chip" onclick="setLogActionFilter('mocked', this)">Mocked</button>
      <button type="button" class="btn btn-secondary btn-sm filter-chip log-action-chip" onclick="setLogActionFilter('direct', this)">Direct</button>
      <button type="button" class="btn btn-secondary btn-sm filter-chip log-action-chip" onclick="setLogActionFilter('proxied', this)">Proxied / Leases</button>
      <button type="button" class="btn btn-secondary btn-sm filter-chip log-action-chip" onclick="setLogActionFilter('error', this)">Errors / 407</button>
    </div>
    <table id="logsTable">
      <thead>
        <tr>
          <th>Time</th>
          <th>Client IP</th>
          <th>Method</th>
          <th>Host &amp; URL</th>
          <th>Category</th>
          <th>Action</th>
          <th>Data Saved</th>
        </tr>
      </thead>
      <tbody>{log_rows}</tbody>
    </table>
  </section>

  <section id="add-proxies" class="form-box">
    <h3>➕ Add Multiple Upstream Proxies</h3>
    <div style="border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:14px;background:var(--surface-2);">
      <div style="font-size:13px;font-weight:600;color:var(--title);margin-bottom:8px;">Quick Add Single Proxy or Host Range (<code>Server address / Port / Account / Password</code> &middot; e.g. <code>jp-tok-v150-159.prod.surfshark.com:443</code>)</div>
      <div class="row-flex" style="margin-bottom:8px;">
        <select id="singleProtocol" aria-label="Proxy protocol" style="max-width:110px;">
          <option value="http">http</option>
          <option value="https">https</option>
          <option value="socks5">socks5</option>
        </select>
        <input type="text" id="singleServer" placeholder="Server address or range (e.g. jp-tok-v150-159.prod.surfshark.com:443)" style="flex:2;min-width:240px;">
        <input type="number" id="singlePort" min="1" max="65535" placeholder="Port (or :port above)" style="max-width:155px;">
        <input type="text" id="singleAccount" placeholder="Account (username)" style="flex:1;min-width:150px;">
        <input type="password" id="singlePassword" placeholder="Password" style="flex:1;min-width:150px;">
      </div>
      <div class="row-flex" style="justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
        <div class="row-flex" style="gap:14px;">
          <label class="muted" style="font-size:13px;display:flex;align-items:center;gap:6px;cursor:pointer;">
            <input type="checkbox" id="groupProxyChk" checked style="width:auto;margin:0;"> Group Proxy (1 row for <code>150-159</code>, <code>{{050-059}}</code>, <code>[1-10]</code>)
          </label>
          <label class="muted" style="font-size:13px;display:flex;align-items:center;gap:6px;cursor:pointer;">
            <input type="checkbox" id="autoRoundRobinChk" checked style="width:auto;margin:0;"> Auto Round-Robin
          </label>
        </div>
        <div class="row-flex" style="gap:8px;">
          <button class="btn btn-secondary btn-sm" type="button" onclick="checkProxyRange(this, false)">🔍 Check Range</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="checkProxyRange(this, true)">⚡ Check &amp; Add Group</button>
          <button class="btn btn-sm" type="button" onclick="submitStructuredProxy()">Add Proxy</button>
        </div>
      </div>
      <div id="rangeCheckResults" style="display:none;margin-top:12px;border-top:1px solid var(--border);padding-top:10px;font-size:12px;"></div>
    </div>
    <p class="muted" style="font-size:13px;margin-top:0;">Or bulk import multiple proxies / ranges (1 per line): <code>1.2.3.4</code>, <code>192.0.2.150-159</code>, <code>https://user:pass@jp-tok-v150-159.prod.surfshark.com:443</code>, or <code>socks5://user:pass@host:port</code> (also accepts pasted <code>curl -x ...</code>).</p>
    <textarea id="proxyLines" placeholder="1.2.3.4 (defaults to port 8080)&#10;https://user:pass@host:443&#10;http://username:password@host:port&#10;socks5://username:password@host:port"></textarea>
    <div class="row-flex" style="margin-bottom:12px;">
      <input type="text" id="countryCode" value="" placeholder="Country (optional, e.g. US, VN)" style="max-width:210px;">
      <input type="text" id="proxyPoolName" placeholder="Pool (e.g. residential, static_isp_us)" style="max-width:230px;">
      <input type="text" id="proxyTag" placeholder="Tag (e.g. residential, mobile)" style="max-width:200px;">
      <label class="muted" style="font-size:13px;display:flex;align-items:center;gap:6px;cursor:pointer;">
        <input type="checkbox" id="appendCc" style="width:auto;margin:0;"> Append <code>-cc-&lt;country&gt;</code>
      </label>
    </div>
    <button class="btn" onclick="submitMultiProxy()">Add Bulk Proxies to Pool</button>
  </section>
</div>

<div id="toast" role="status" aria-live="polite"></div>
<script>{js}</script>
</body>
</html>"##,
        rr_chk = check(strategy == ProxyRotationStrategy::RoundRobin),
        lf_chk = check(strategy == ProxyRotationStrategy::LowestFailures),
        ss_chk = check(strategy == ProxyRotationStrategy::StickySession),
        rn_chk = check(strategy == ProxyRotationStrategy::Random),
        up_chk = check(is_upstream_default),
        dr_chk = check(is_direct_default),
        rr_sel = if strategy == ProxyRotationStrategy::RoundRobin {
            "selected"
        } else {
            ""
        },
        lf_sel = if strategy == ProxyRotationStrategy::LowestFailures {
            "selected"
        } else {
            ""
        },
        ss_sel = if strategy == ProxyRotationStrategy::StickySession {
            "selected"
        } else {
            ""
        },
        rn_sel = if strategy == ProxyRotationStrategy::Random {
            "selected"
        } else {
            ""
        },
        cache_hits = metrics.cache_hits,
    )
}
