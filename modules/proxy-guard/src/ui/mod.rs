//! Interactive HTML Dashboard for Proxy Guard & Upstream Proxy Pool.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

mod charts;
mod local_bridge;
mod module_proxy;
mod options;
mod routing;
mod scripts;
mod scripts_bridge;
mod scripts_bulk;
mod scripts_grouping;
mod scripts_module_proxy;
mod styles;
mod tables;

use crate::domain::{DefaultRoute, ProxyRotationStrategy};
use crate::ports::{MetricsPort, ProxyPoolManagementPort, RuleManagementPort};
use crate::service::ProxyGuardService;
use module_proxy::ModuleProxyView;
use options::{
    collect_pool_tag_options, render_dashboard_quick_selects, render_edit_proxy_modal,
    render_sticky_template_select,
};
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

#[allow(clippy::too_many_lines)]
pub fn render_dashboard_html_with_context(
    service: &ProxyGuardService,
    request_host: Option<&str>,
    behind_cloudflare: bool,
) -> String {
    service.reload_live_state();
    let now_secs = current_epoch_secs();
    let metrics = service.get_metrics();
    let checkpoint_html = if let Some((cp, delta)) = service.compute_checkpoint_delta_for(&metrics)
    {
        let lbl = cp
            .label
            .as_deref()
            .map(|s| format!(" ({})", html_escape(s)))
            .unwrap_or_default();
        let since_utc = html_escape(&cp.created_at_utc);
        let mins = delta.elapsed_secs / 60;
        let used_compact = crate::domain::format_bytes_compact(delta.resi_upstream_bytes);
        let saved_compact = crate::domain::format_bytes_compact(delta.resi_bytes_saved);
        let bridge_delta_note = if delta.bridge_resi_upstream_bytes > 0
            || delta.bridge_resi_requests > 0
        {
            format!(
                " &middot; Bridge RESI <strong style=\"color:#a371f7;\">{}</strong> ({} reqs, $0/GB)",
                crate::domain::format_bytes_compact(delta.bridge_resi_upstream_bytes),
                delta.bridge_resi_requests
            )
        } else {
            String::new()
        };
        format!(
            r#"<div id="checkpoint-delta-bar" style="margin-top:10px;padding:8px 12px;border:1px solid var(--border);border-radius:6px;background:rgba(56,139,253,0.08);display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;font-size:12px;">
      <span>📍 <strong>Since Last Checkpoint{lbl}</strong> <span class="muted">({since_utc} UTC &middot; {mins}m elapsed)</span>: RESI Used <strong style="color:#f0883e;">{used_compact}</strong> ({} reqs){bridge_delta_note} &middot; RESI Saved <strong style="color:#3fb950;">{saved_compact}</strong> ({} blocked, {} direct) &middot; <strong>{:.1}%</strong> window reduction &middot; <strong style="color:#3fb950;">${:.4}</strong> saved</span>
      <button type="button" class="btn btn-secondary btn-sm" onclick="clearMetricsCheckpoint()" style="padding:2px 8px;font-size:11px;">✕ Clear</button>
    </div>"#,
            delta.resi_requests,
            delta.resi_blocked_requests,
            delta.resi_direct_bypassed_requests,
            delta.resi_data_reduction_percentage,
            delta.resi_cost_saved_usd,
        )
    } else {
        String::new()
    };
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
        ProxyRotationStrategy::DynamicClean => "Dynamic Clean (Static → Resi RR)",
        ProxyRotationStrategy::CleanStrict => "Clean Strict (Verified ≥85 SLA)",
        ProxyRotationStrategy::CostBandit => "Cost Bandit (Thompson γ=0.999)",
        ProxyRotationStrategy::P2cPeakEwma => "P2C + Peak-EWMA (Low Latency)",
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

    let metered_upstream_bytes = metrics.reconciled_metered_upstream_bytes();
    let resi_upstream_bytes = metrics.residential_upstream_bytes();
    let bridge_resi_upstream_bytes = metrics.bridge_resi_upstream_bytes();
    let bridge_resi_reqs = metrics.bridge_resi_requests();
    let static_upstream_bytes = metrics.static_unmetered_upstream_bytes();
    let static_reqs = metrics.static_unmetered_requests();
    let (resi_tx_bytes, resi_rx_bytes) = metrics.residential_tx_rx_bytes();
    let resi_reqs = metrics.residential_requests();
    let resi_saved_bytes = metrics.effective_resi_bytes_saved();
    let resi_blocked_reqs = metrics.effective_resi_blocked_requests();
    let direct_bypass_note = if metrics.direct_bypassed_requests > 0 {
        format!(" &middot; {} direct CDN", metrics.direct_bypassed_requests)
    } else {
        String::new()
    };
    let est_unmetered_bytes = metrics.estimated_unmetered_upstream_bytes;
    let mb_saved = (resi_saved_bytes as f64) / 1_048_576.0;
    let gb_saved = (resi_saved_bytes as f64) / 1_073_741_824.0;
    let gb_resi_used = (resi_upstream_bytes as f64) / 1_073_741_824.0;
    let resi_total_bytes = resi_saved_bytes.saturating_add(resi_upstream_bytes);
    let gb_resi_total = (resi_total_bytes as f64) / 1_073_741_824.0;
    let resi_opt_pct = metrics.resi_optimization_percentage();
    let resi_used_pct = if resi_total_bytes > 0 {
        (100.0 - resi_opt_pct).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let gb_upstream = (metered_upstream_bytes as f64) / 1_073_741_824.0;
    let gb_upstream_decimal = (metered_upstream_bytes as f64) / 1_000_000_000.0;

    let cost_per_gb = metrics.cost_per_gb_usd;
    let cost_saved = metrics.resi_cost_saved_usd();
    let total_proxies = proxies.len();
    let quarantined_count = proxies
        .iter()
        .filter(|p| p.is_auth_quarantined(now_secs))
        .count();
    let pool_total_ok: u64 = proxies.iter().map(|p| p.success_count).sum();
    let pool_total_fail: u64 = proxies.iter().map(|p| u64::from(p.failure_count)).sum();

    let pool_tag_opts = collect_pool_tag_options(&proxies, &rules);
    let quick_selects = render_dashboard_quick_selects(&pool_tag_opts);
    let charts_html = charts::render_charts_section(&metrics, &proxies, now_secs);
    let client_allowlist_csv = html_escape(&service.get_client_ip_allowlist().join(", "));
    let resi_allowed_providers_csv = html_escape(&service.get_resi_allowed_providers().join(", "));
    let max_concurrent_per_proxy = service.get_max_concurrent_per_proxy();
    let module_proxy_html = module_proxy::render_module_proxy_section(&ModuleProxyView {
        mp_host: &mp_host,
        mp_port,
        listener_port,
        mp_server: &mp_server,
        mp_status_badge,
        behind_cloudflare,
        password_required,
        client_allowlist_csv: &client_allowlist_csv,
        resi_allowed_providers_csv: &resi_allowed_providers_csv,
        max_concurrent_per_proxy,
        filter_items: &pool_tag_opts.filter_items,
    });
    let local_bridge_html = local_bridge::render_local_bridge_panel(service);
    let proxy_rows = render_proxy_rows(&proxies, now_secs);
    let (logs_count, log_rows) = render_log_rows(service);

    let check = |cond: bool| {
        if cond {
            "<span class='menu-check'>✓</span>"
        } else {
            ""
        }
    };
    let selected_attr = |cond: bool| if cond { "selected" } else { "" };
    let edit_proxy_modal_html =
        render_edit_proxy_modal(&quick_selects.edit_pool, &quick_selects.edit_tags);
    let add_pool_select = quick_selects.add_pool;
    let add_tag_select = quick_selects.add_tag;
    let add_sticky_template_select = render_sticky_template_select(
        "proxyStickyTemplateSelect",
        "proxyStickyTemplate",
        "Add proxy sticky template",
    );

    let routing_html =
        routing::render_routing_section(service, &rules, &default_route, cost_per_gb);
    let mut pool_options = String::from("<option value=\"all\">All Pools</option>");
    let unique_pools: BTreeSet<&str> = proxies
        .iter()
        .map(|p| p.pool_name.as_deref().unwrap_or("default"))
        .collect();
    for pool in unique_pools {
        let ep = html_escape(pool);
        pool_options.push_str(&format!("<option value=\"{ep}\">{ep}</option>"));
    }
    let mut country_options =
        String::from("<option value=\"all\">All Countries / Regions</option>");
    let mut unique_countries: BTreeSet<String> = BTreeSet::new();
    let mut unique_regions: BTreeSet<String> = BTreeSet::new();
    for p in &proxies {
        if let Some(cc) = p.country.as_deref() {
            unique_countries.insert(cc.to_string());
        } else if p.is_region_only() {
            if let Some(reg) = p.effective_region() {
                unique_regions.insert(reg.to_string());
            } else {
                unique_countries.insert("-".to_string());
            }
        } else {
            unique_countries.insert("-".to_string());
        }
    }
    for cc in &unique_countries {
        if cc == "-" {
            continue;
        }
        let ec = html_escape(cc);
        country_options.push_str(&format!("<option value=\"{ec}\">{ec}</option>"));
    }
    for reg in &unique_regions {
        let er = html_escape(reg);
        country_options.push_str(&format!(
            "<option value=\"REGION:{er}\">🌐 Region {er} (No Country)</option>"
        ));
    }
    if unique_countries.contains("-") {
        country_options.push_str("<option value=\"-\">Unspecified</option>");
    }
    let mut tag_options = String::from("<option value=\"all\">All Tags</option>");
    let mut unique_tags: BTreeSet<&str> = BTreeSet::new();
    let mut has_untagged = false;
    for p in &proxies {
        let mut row_has_tag = false;
        for tag in &p.tags {
            let trimmed = tag.trim();
            if !trimmed.is_empty() {
                unique_tags.insert(trimmed);
                row_has_tag = true;
            }
        }
        if !row_has_tag {
            has_untagged = true;
        }
    }
    for tag in unique_tags {
        let et = html_escape(tag);
        tag_options.push_str(&format!("<option value=\"{et}\">{et}</option>"));
    }
    if has_untagged {
        tag_options.push_str("<option value=\"-\">Untagged</option>");
    }
    let cache_saved_compact = crate::domain::format_bytes_compact(metrics.cache_bytes_saved);
    let resi_compact = crate::domain::format_bytes_compact(resi_upstream_bytes);
    let resi_tx_compact = crate::domain::format_bytes_compact(resi_tx_bytes);
    let resi_rx_compact = crate::domain::format_bytes_compact(resi_rx_bytes);
    let bridge_resi_compact = crate::domain::format_bytes_compact(bridge_resi_upstream_bytes);
    let gb_bridge_resi = (bridge_resi_upstream_bytes as f64) / 1_073_741_824.0;
    let bridge_resi_card_html = if bridge_resi_upstream_bytes > 0 || bridge_resi_reqs > 0 {
        format!(
            r#"<div style="padding:8px 12px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);"><div class="muted" style="font-size:11px;">Bridge RESI (Sub / Unmetered)</div><div style="font-size:16px;font-weight:700;color:#a371f7;">{gb_bridge_resi:.4} GB <span class="muted" style="font-size:12px;font-weight:400;">({bridge_resi_compact})</span></div><div class="muted" style="font-size:11px;">{bridge_resi_reqs} reqs &middot; $0/GB metered Bifrost</div></div>"#
        )
    } else {
        String::new()
    };
    let non_resi_bytes = metered_upstream_bytes.saturating_sub(resi_upstream_bytes);
    let non_resi_compact = crate::domain::format_bytes_compact(non_resi_bytes);
    let effective_static_bytes = if static_upstream_bytes > 0 || non_resi_bytes == 0 {
        static_upstream_bytes
    } else {
        non_resi_bytes
    };
    let static_compact = crate::domain::format_bytes_compact(effective_static_bytes);
    let other_non_resi_bytes = non_resi_bytes
        .saturating_sub(effective_static_bytes)
        .saturating_sub(bridge_resi_upstream_bytes);
    let legacy_other_note = if other_non_resi_bytes > 0 {
        format!(
            " &middot; +{} default pool",
            crate::domain::format_bytes_compact(other_non_resi_bytes)
        )
    } else {
        String::new()
    };
    let tx_compact = crate::domain::format_bytes_compact(metrics.bytes_tx);
    let rx_compact = crate::domain::format_bytes_compact(metrics.bytes_rx);
    let upstream_metric_headline = if metered_upstream_bytes == 0 && est_unmetered_bytes > 0 {
        format!(
            "~{:.4} GB est.",
            (est_unmetered_bytes as f64) / 1_073_741_824.0
        )
    } else {
        format!("{gb_upstream:.4} GB")
    };
    let unmetered_note = if est_unmetered_bytes > 0 {
        format!(
            " &middot; +{} unmetered fwd (~{} est.)",
            metrics.unmetered_forwarded_requests,
            crate::domain::format_bytes_compact(est_unmetered_bytes)
        )
    } else {
        String::new()
    };

    let version = env!("CARGO_PKG_VERSION");
    let storage_label = html_escape(service.storage_backend_label());
    let css = styles::DASHBOARD_CSS;
    let js = format!(
        "{}\n{}\n{}\n{}\n{}",
        scripts_bulk::BULK_ACTIONS_JS,
        scripts_grouping::GROUPING_JS,
        scripts_module_proxy::MODULE_PROXY_JS,
        scripts_bridge::LOCAL_BRIDGE_JS,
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
      <a class="nav-link" href="#resi-efficiency">RESI Stats</a>
      <a class="nav-link" href="#module-proxy">Module Proxy</a>
      <a class="nav-link" href="#charts">Charts</a>
      <a class="nav-link" href="#proxies">Proxy Pool</a>
      <a class="nav-link" href="#routing">Split Routing</a>
      <a class="nav-link" href="#logs">Live Logs</a>
      <a class="nav-link" href="#local-bridges">Mihomo / Gost</a>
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
          <button class="menu-item" onclick="setStrategy('dynamic_clean')"><span>Dynamic Clean (Static → Resi RR)</span>{dc_chk}</button>
          <button class="menu-item" onclick="setStrategy('cost_bandit')"><span>Cost Bandit (Thompson &gamma;=0.999)</span>{cb_chk}</button>
          <button class="menu-item" onclick="setStrategy('p2c_peak_ewma')"><span>P2C + Peak-EWMA (Low Latency)</span>{pe_chk}</button>
          <div class="menu-divider"></div>
          <div class="menu-section">Default Split Route</div>
          <button class="menu-item" onclick="setDefaultRoute('forward_upstream')"><span>Forward Upstream</span>{up_chk}</button>
          <button class="menu-item" onclick="setDefaultRoute('direct')"><span>Direct Bypass (0 GB)</span>{dr_chk}</button>
          <div class="menu-divider"></div>
          <div class="menu-section">Dashboard &amp; Data</div>
          <button class="menu-item" onclick="toggleAutoRefresh()"><span>Auto-Refresh</span><span id="autoRefreshState" class="muted">OFF</span></button>
          <button class="menu-item" onclick="setMetricsCheckpoint()"><span>Set Delta Checkpoint</span><span>📍</span></button>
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
      <div class="card-sub">RESI only: {mb_saved:.2} MB saved ({resi_opt_pct:.1}% of {gb_resi_total:.4} GB RESI)</div>
    </div>
    <div class="card">
      <div class="card-sub" style="margin-top:0;">Upstream Used (GB)</div>
      <div class="metric" style="color:#79c0ff;" title="Decimal SI: {gb_upstream_decimal:.4} GB">{upstream_metric_headline}</div>
      <div class="card-sub">RESI {resi_compact} &middot; Non-RESI {non_resi_compact} &middot; TX {tx_compact} / RX {rx_compact} &middot; SI {gb_upstream_decimal:.3} GB{unmetered_note} &middot; {cache_hits} cache hits ({cache_saved_compact})</div>
    </div>
    <div class="card card-green">
      <div class="card-sub" style="margin-top:0;">Cost Saved (USD)</div>
      <div class="metric">${cost_saved:.4}</div>
      <div class="card-sub">RESI only @${cost_per_gb:.2} / GB</div>
    </div>
  </section>

  <section id="resi-efficiency" class="card" style="margin-bottom:20px;">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:12px;flex-wrap:wrap;">
      <strong style="color:#f0f6fc;">📊 Data Optimization Efficiency &middot; RESI Used vs. RESI Saved</strong>
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <span style="font-size:13px;color:var(--green);font-weight:600;">{resi_opt_pct:.1}% RESI Optimized ({gb_saved:.4} GB saved vs. {gb_resi_used:.4} GB RESI used &middot; Static logs/GB skipped)</span>
        <button type="button" class="btn btn-secondary btn-sm" onclick="setMetricsCheckpoint()" title="Save non-destructive baseline checkpoint to measure future RESI delta">📍 Checkpoint</button>
      </div>
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-bottom:10px;font-size:13px;">
      <div style="padding:8px 12px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);">
        <div class="muted" style="font-size:11px;">RESI Pool Used (Metered)</div>
        <div style="font-size:16px;font-weight:700;color:#f0883e;">{gb_resi_used:.4} GB <span class="muted" style="font-size:12px;font-weight:400;">({resi_compact})</span></div>
        <div class="muted" style="font-size:11px;">{resi_reqs} reqs &middot; TX {resi_tx_compact} / RX {resi_rx_compact}</div>
      </div>
      <div style="padding:8px 12px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);">
        <div class="muted" style="font-size:11px;">RESI Optimized (GB Saved)</div>
        <div style="font-size:16px;font-weight:700;color:#3fb950;">{gb_saved:.4} GB <span class="muted" style="font-size:12px;font-weight:400;">({mb_saved:.2} MB)</span></div>
        <div class="muted" style="font-size:11px;">{resi_blocked_reqs} RESI blocked{direct_bypass_note} &middot; ${cost_saved:.4} saved</div>
      </div>
      {bridge_resi_card_html}
      <div style="padding:8px 12px;border:1px solid var(--border);border-radius:6px;background:var(--surface-2);">
        <div class="muted" style="font-size:11px;">Static / Unmetered Non-RESI</div>
        <div style="font-size:16px;font-weight:700;color:#79c0ff;">{static_compact} <span class="muted" style="font-size:12px;font-weight:400;">({static_reqs} reqs &middot; logs skipped)</span></div>
        <div class="muted" style="font-size:11px;">Direct pass-through &middot; 0 fake GB savings{legacy_other_note}</div>
      </div>
    </div>
    <div class="bar-track" style="height:10px;">
      <div class="bar-seg" style="width:{resi_opt_pct:.1}%;background:linear-gradient(90deg,#238636,#3fb950);" title="RESI Saved: {gb_saved:.4} GB ({resi_opt_pct:.1}%)"></div>
      <div class="bar-seg" style="width:{resi_used_pct:.1}%;background:#f0883e;" title="RESI Used: {gb_resi_used:.4} GB ({resi_used_pct:.1}%)"></div>
    </div>
    {checkpoint_html}
  </section>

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
        <button id="batchEditSelectedProxiesBtn" class="btn btn-sm btn-secondary" onclick="openBatchEditProxyModal()" disabled style="display:none;" title="Batch update password/fields on checked proxy records">🔑 Batch Edit (<span id="selectedProxyEditCount">0</span>)</button>
        <button id="deleteSelectedProxiesBtn" class="btn btn-sm btn-del" onclick="removeSelectedProxies()" disabled style="display:none;" title="Delete checked proxy records">🗑️ Delete Selected (<span id="selectedProxyCount">0</span>)</button>
        <span class="muted" style="font-size:13px;">Strategy: <strong>{strat_str}</strong></span>
        <select aria-label="Rotation strategy" onchange="setStrategy(this.value)" style="width:auto;padding:4px 8px;font-size:12px;">
          <option value="round_robin" {rr_sel}>Round-Robin</option>
          <option value="lowest_failures" {lf_sel}>Lowest Failures</option>
          <option value="sticky_session" {ss_sel}>Sticky 10m (Auto-Rotate)</option>
          <option value="random" {rn_sel}>Random</option>
          <option value="dynamic_clean" {dc_sel}>Dynamic Clean (Static → Resi RR)</option>
          <option value="cost_bandit" {cb_sel}>Cost Bandit (Thompson &gamma;=0.999)</option>
          <option value="p2c_peak_ewma" {pe_sel}>P2C + Peak-EWMA (Low Latency)</option>
        </select>
      </div>
    </div>
    <div class="filter-bar">
      <input type="text" id="proxySearch" oninput="filterProxies()" placeholder="Filter name, host, country, region, tag..." style="flex:2;min-width:190px;padding:4px 8px;font-size:12px;">
      <select id="proxyPoolFilter" aria-label="Filter by pool" onchange="filterProxies()" style="width:auto;min-width:130px;padding:4px 8px;font-size:12px;">{pool_options}</select>
      <select id="proxyCountryFilter" aria-label="Filter by country or region" onchange="filterProxies()" style="width:auto;min-width:140px;padding:4px 8px;font-size:12px;">{country_options}</select>
      <select id="proxyTagFilter" aria-label="Filter by tag" onchange="filterProxies()" style="width:auto;min-width:125px;padding:4px 8px;font-size:12px;">{tag_options}</select>
      <button type="button" id="groupByCountryBtn" class="btn btn-secondary btn-sm filter-chip active" onclick="toggleGroupByCountry(this)" title="Group proxy rows by country / region">🌍 Group by Country</button>
      <button type="button" id="groupByTagBtn" class="btn btn-secondary btn-sm filter-chip" onclick="toggleGroupByTag(this)" title="Group proxy rows by tag">🏷️ Group by Tags</button>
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
          <th>Country / Region</th>
          <th>Tags</th>
          <th>Success / Fail</th>
          <th>Status</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>{proxy_rows}</tbody>
    </table>
{edit_proxy_modal_html}
  </section>

{routing_html}

  <section id="logs" class="card card-table">
    <div class="card-header">
      <div>
        <h3 style="margin:0;">📋 Live Intercepted Request Logs (RESI &amp; Errors)</h3>
        <div class="card-sub">RESI optimization audit trail &amp; proxy health alerts &mdash; routine static_ip traffic excluded (last {logs_count})</div>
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
    {local_bridge_html}
    <div style="border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:14px;background:var(--surface-2);">
      <div style="font-size:13px;font-weight:600;color:var(--title);margin-bottom:8px;">Quick Add Single Proxy or Host Range (<code>Server address / Port / Account / Password</code> &middot; e.g. <code>na1.px.enzonic.com:21403</code> or <code>jp-tok-v150-159.prod.surfshark.com:443</code>)</div>
      <div class="row-flex" style="margin-bottom:8px;">
        <select id="singleProtocol" aria-label="Proxy protocol" style="max-width:110px;">
          <option value="http">http</option>
          <option value="https">https</option>
          <option value="socks5">socks5</option>
        </select>
        <input type="text" id="singleServer" placeholder="Server address or range (e.g. na1.px.enzonic.com:21403)" style="flex:2;min-width:240px;">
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
    <p class="muted" style="font-size:13px;margin-top:0;">Or bulk import multiple proxies / ranges (1 per line): <code>https://user:pass@na1.px.enzonic.com:21403 &lt;= na1</code>, <code>https://user:pass@eu1.px.enzonic.com:21403 &lt;= eu1</code>, or pasted <code>curl -x ...</code> commands. Regional proxies (<code>na1</code>, <code>eu1</code>, or Region selected below) automatically serve <strong>only requests without a fixed country filter</strong>.</p>
    <textarea id="proxyLines" placeholder="curl -s --max-time 10 --proxy-insecure -x &quot;https://u658:pass@na1.px.enzonic.com:21403&quot; https://ifconfig.me &lt;= na1&#10;https://user:pass@eu1.px.enzonic.com:21403 &lt;= eu1&#10;http://username:password@host:port&#10;socks5://username:password@host:port"></textarea>
    <div class="row-flex" style="margin-bottom:10px;">
      <input type="text" id="countryCode" value="" placeholder="Country (optional, e.g. US, VN)" style="max-width:195px;">
      <select id="proxyRegionCode" aria-label="Auto region (only for requests without country)" onchange="onAddProxyRegionChange()" title="Region-only mode: proxy serves only requests that do NOT specify a fixed country" style="max-width:235px;">
        <option value="">Region: Auto from Host / None</option>
        <option value="auto">🌐 Auto Region (GeoIP · No Country)</option>
        <option value="NA">🌐 NA — North America (No Country)</option>
        <option value="EU">🌐 EU — Europe (No Country)</option>
        <option value="AS">🌐 AS — Asia-Pacific (No Country)</option>
        <option value="SA">🌐 SA — South America (No Country)</option>
        <option value="OC">🌐 OC — Oceania (No Country)</option>
        <option value="AF">🌐 AF — Africa (No Country)</option>
        <option value="ME">🌐 ME — Middle East (No Country)</option>
      </select>
      {add_pool_select}
      {add_tag_select}
      <label class="muted" style="font-size:13px;display:flex;align-items:center;gap:6px;cursor:pointer;">
        <input type="checkbox" id="appendCc" style="width:auto;margin:0;"> Append <code>-cc-&lt;country&gt;</code>
      </label>
    </div>
    <div class="row-flex" style="margin-bottom:12px;align-items:center;">
      <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:6px;cursor:pointer;white-space:nowrap;">
        <input type="checkbox" id="proxyStickyEnabled" style="width:auto;margin:0;"> Sticky / Dynamic Template
      </label>
      {add_sticky_template_select}
      <input type="number" id="proxyStickyTtl" min="60" max="86400" value="900" placeholder="TTL (s)" style="max-width:110px;">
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
        dc_chk = check(strategy == ProxyRotationStrategy::DynamicClean),
        cb_chk = check(strategy == ProxyRotationStrategy::CostBandit),
        pe_chk = check(strategy == ProxyRotationStrategy::P2cPeakEwma),
        up_chk = check(is_upstream_default),
        dr_chk = check(is_direct_default),
        rr_sel = selected_attr(strategy == ProxyRotationStrategy::RoundRobin),
        lf_sel = selected_attr(strategy == ProxyRotationStrategy::LowestFailures),
        ss_sel = selected_attr(strategy == ProxyRotationStrategy::StickySession),
        rn_sel = selected_attr(strategy == ProxyRotationStrategy::Random),
        dc_sel = selected_attr(strategy == ProxyRotationStrategy::DynamicClean),
        cb_sel = selected_attr(strategy == ProxyRotationStrategy::CostBandit),
        pe_sel = selected_attr(strategy == ProxyRotationStrategy::P2cPeakEwma),
        cache_hits = metrics.cache_hits,
    )
}
