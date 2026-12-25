//! HTML Table Row Renderers for Upstream Proxies and Live Logs.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

use crate::domain::UpstreamProxy;
use crate::ports::MetricsPort;
use crate::service::ProxyGuardService;
use crate::ui::html_escape;

pub(super) fn render_proxy_rows(proxies: &[UpstreamProxy], now_secs: u64) -> String {
    if proxies.is_empty() {
        return "<tr><td colspan='11' style='text-align:center;color:#888;padding:24px;'>No upstream proxies registered in pool. Add proxies using the form below.</td></tr>".to_string();
    }

    let mut proxy_rows = String::with_capacity(proxies.len() * 440);
    for p in proxies {
        let masked = p.to_masked();
        let base_user_display = masked
            .auth
            .as_ref()
            .map(|a| html_escape(&a.username))
            .unwrap_or_else(|| "-".to_string());
        let user_display = if let Some(sticky) = p.sticky_session.as_ref().filter(|s| s.enabled) {
            let tmpl_hint = sticky
                .username_template
                .as_deref()
                .filter(|t| !t.is_empty())
                .map_or_else(|| "Auto sticky template".to_string(), html_escape);
            format!(
                "{base_user_display}<div style='margin-top:3px;'><span class='badge info' title='Sticky template ({tmpl_hint})'>Sticky &middot; {}s</span></div>",
                sticky.ttl_secs
            )
        } else {
            base_user_display
        };
        let is_region_only = p.is_region_only();
        let effective_reg = p.effective_region().unwrap_or("");
        let row_country_key = if let Some(cc) = p.country.as_deref() {
            cc.to_string()
        } else if is_region_only && !effective_reg.is_empty() {
            format!("REGION:{effective_reg}")
        } else {
            "-".to_string()
        };
        let country_cell_html = if let Some(cc) = p.country.as_deref() {
            html_escape(cc)
        } else if is_region_only && !effective_reg.is_empty() {
            format!(
                "<span class='badge info' title='Region-only proxy ({}): only serves requests without a fixed country filter'>🌐 {} (Region)</span>",
                html_escape(effective_reg),
                html_escape(effective_reg)
            )
        } else if p.is_multi_country_rotating() {
            "<span class='badge info' title='Multi-country rotating bridge: rotates across multiple countries and never serves fixed-country queries'>🔄 Multi-Country</span>".to_string()
        } else if is_region_only {
            "<span class='badge info' title='Region-only proxy: only serves requests without a fixed country filter'>🌐 Region-Only</span>".to_string()
        } else {
            "-".to_string()
        };
        let pool_display = p.pool_name.as_deref().unwrap_or("default");
        let tags_display = if p.tags.is_empty() {
            "-".to_string()
        } else {
            p.tags
                .iter()
                .map(|t| format!("<span class='tag'>{}</span>", html_escape(t)))
                .collect::<Vec<_>>()
                .join(" ")
        };

        let is_quarantined = p.is_auth_quarantined(now_secs);
        let is_in_cooldown = p.is_in_cooldown(now_secs);
        let unhealthy_threshold = p.unhealthy_failure_threshold();
        let status_key = if !p.enabled {
            "disabled"
        } else if is_quarantined {
            "quarantined"
        } else if is_in_cooldown {
            "cooldown"
        } else if p.failure_count == 0 {
            "healthy"
        } else {
            "failing"
        };
        let status_badge = if !p.enabled {
            "<span class='badge warn'>Disabled</span>".to_string()
        } else if is_quarantined {
            let rem = p
                .quarantined_until_epoch_secs
                .unwrap_or(now_secs)
                .saturating_sub(now_secs);
            format!("<span class='badge quarantine'>407 Quarantined ({rem}s)</span>")
        } else if is_in_cooldown {
            let rem = p
                .cooldown_until_epoch_secs
                .unwrap_or(now_secs)
                .saturating_sub(now_secs);
            format!("<span class='badge warn'>Cooldown ({rem}s)</span>")
        } else if p.failure_count == 0 {
            "<span class='badge ok'>Healthy</span>".to_string()
        } else if p.failure_count < unhealthy_threshold {
            "<span class='badge warn'>Recovering</span>".to_string()
        } else {
            "<span class='badge err'>Failing</span>".to_string()
        };
        let error_detail = if let Some(ref err) = p.last_error {
            let escaped_err = html_escape(err);
            let time_suffix = p
                .last_error_at
                .as_deref()
                .map(|t| format!(" <span style='color:#8b949e;'>({})</span>", html_escape(t)))
                .unwrap_or_default();
            format!(
                "<div style='margin-top:4px;max-width:260px;font-size:11px;color:#f85149;white-space:normal;word-break:break-word;line-height:1.3;' title='{escaped_err}'>{escaped_err}{time_suffix}</div>"
            )
        } else if is_quarantined || is_in_cooldown || p.failure_count > 0 {
            "<div style='margin-top:3px;font-size:11px;color:#8b949e;'>Click Test to inspect live error</div>".to_string()
        } else {
            String::new()
        };
        let status_cell = format!("{status_badge}{error_detail}");

        let escaped_id = html_escape(&p.id);
        let escaped_name = html_escape(&p.name);
        let escaped_pool = html_escape(pool_display);
        let escaped_pool_raw = html_escape(p.pool_name.as_deref().unwrap_or(""));
        let escaped_cc = html_escape(&row_country_key);
        let escaped_cc_raw = html_escape(p.country.as_deref().unwrap_or(""));
        let escaped_reg_raw = html_escape(effective_reg);
        let region_only_str = if is_region_only { "true" } else { "false" };
        let escaped_host = html_escape(&p.host);
        let escaped_account =
            html_escape(p.auth.as_ref().map(|a| a.username.as_str()).unwrap_or(""));
        let escaped_tags = html_escape(&p.tags.join(", "));
        let tags_csv = p
            .tags
            .iter()
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        let escaped_tags_attr = html_escape(&tags_csv);
        let enabled_str = if p.enabled { "true" } else { "false" };
        let sticky_enabled_str = if p.sticky_session.as_ref().is_some_and(|s| s.enabled) {
            "true"
        } else {
            "false"
        };
        let sticky_ttl = p.sticky_session.as_ref().map(|s| s.ttl_secs).unwrap_or(900);
        let escaped_sticky_tmpl = html_escape(
            p.sticky_session
                .as_ref()
                .and_then(|s| s.username_template.as_deref())
                .unwrap_or(""),
        );
        let use_module_btn = format!(
            "<button class='btn-sm btn-secondary' data-proxy-id='{escaped_id}' data-pool='{escaped_pool}' data-country='{escaped_cc}' data-region='{escaped_reg_raw}' data-region-only='{region_only_str}' onclick='connectProxyToModule(this.dataset.proxyId, this.dataset.pool, this.dataset.country, this.dataset.region)' title='Pin Module Proxy to this upstream proxy &amp; copy tool setup'>Use Module</button> "
        );
        let edit_btn = format!(
            "<button class='btn-sm btn-secondary' data-proxy-id='{escaped_id}' data-name='{escaped_name}' data-pool='{escaped_pool_raw}' data-protocol='{}' data-host='{escaped_host}' data-port='{}' data-account='{escaped_account}' data-country='{escaped_cc_raw}' data-region='{escaped_reg_raw}' data-region-only='{region_only_str}' data-tags='{escaped_tags}' data-enabled='{enabled_str}' data-sticky-enabled='{sticky_enabled_str}' data-sticky-ttl='{sticky_ttl}' data-sticky-template='{escaped_sticky_tmpl}' onclick='openEditProxyModal(this)' title='Edit this proxy record'>Edit</button> ",
            p.protocol.scheme(),
            p.port,
        );
        let group_size = p.group_size();
        let test_title = if group_size > 1 {
            format!("Live-test all {group_size} concrete hosts in this group")
        } else {
            "Send a live test request through this proxy".to_string()
        };
        let test_btn = format!(
            "<button class='btn-sm' data-proxy-id='{escaped_id}' onclick='testProxy(this.dataset.proxyId, this)' title='{test_title}'>Test</button> "
        );
        let restore_btn = if is_quarantined || is_in_cooldown || p.failure_count > 0 {
            format!(
                "<button class='btn-sm btn-restore' data-proxy-id='{escaped_id}' onclick='unquarantineProxy(this.dataset.proxyId)' title='Clear quarantine/cooldown & reset failure count'>Restore</button> "
            )
        } else {
            String::new()
        };
        let host_cell = if group_size > 1 {
            format!(
                "{}<div style='margin-top:3px;'><span class='badge info'>Group &middot; {group_size} IPs</span></div>",
                html_escape(&format!("{}:{}", p.host, p.port))
            )
        } else {
            html_escape(&format!("{}:{}", p.host, p.port))
        };

        let escaped_name = html_escape(&p.name);
        proxy_rows.push_str(&format!(
            r#"<tr data-proxy-row="1" data-pool="{escaped_pool}" data-country="{escaped_cc}" data-region="{escaped_reg_raw}" data-region-only="{region_only_str}" data-tags="{escaped_tags_attr}" data-status="{status_key}" data-unhealthy-threshold="{unhealthy_threshold}">
                <td style='text-align:center;'><input type='checkbox' class='proxy-select-chk' value='{}' aria-label='Select proxy {}' onchange='updateSelectedProxiesBar()' style='width:auto;margin:0;'></td>
                <td><strong>{}</strong></td>
                <td><span class='badge info'>{}</span></td>
                <td><span class='proto'>{:?}</span></td>
                <td>{}</td>
                <td>{}</td>
                <td>{}</td>
                <td>{}</td>
                <td><span class='success-count'>{}</span> / <span class='fail-count'>{}</span></td>
                <td class='status-cell'>{}</td>
                <td style='white-space:nowrap;'>{}{}{}{}<button class='btn-sm btn-del' data-proxy-id='{}' onclick='removeProxy(this.dataset.proxyId)'>Remove</button></td>
            </tr>"#,
            escaped_id,
            escaped_name,
            escaped_name,
            html_escape(pool_display),
            p.protocol,
            host_cell,
            user_display,
            country_cell_html,
            tags_display,
            p.success_count,
            p.failure_count,
            status_cell,
            use_module_btn,
            edit_btn,
            test_btn,
            restore_btn,
            escaped_id,
        ));
    }
    proxy_rows
}

pub(super) fn render_log_rows(service: &ProxyGuardService) -> (usize, String) {
    let recent_logs = service.get_request_logs(30);
    let logs_count = recent_logs.len();
    if recent_logs.is_empty() {
        return (
            0,
            "<tr><td colspan='7' style='text-align:center;color:#888;padding:24px;'>No requests intercepted yet. Active traffic will stream here in real time.</td></tr>".to_string(),
        );
    }

    let mut log_rows = String::with_capacity(recent_logs.len() * 340);
    for log in &recent_logs {
        let action_badge = if log.action.starts_with("Blocked")
            || log.action.starts_with("Report Fail")
            || log.action.starts_with("Quarantined")
            || log.action.starts_with("Test Failed")
            || log.action.starts_with("Test 407")
            || log.action.starts_with("Lease Failed")
            || log.action.starts_with("Upstream Failed")
            || log.action.contains("Failed")
        {
            format!(
                "<span class='badge err'>{}</span>",
                html_escape(&log.action)
            )
        } else if log.action.starts_with("Mocked")
            || log.action.starts_with("Cooldown")
            || log.action.contains("Heavy RESI")
        {
            format!(
                "<span class='badge warn'>{}</span>",
                html_escape(&log.action)
            )
        } else if log.action.contains("Direct") || log.action.starts_with("Leased") {
            format!(
                "<span class='badge info'>{}</span>",
                html_escape(&log.action)
            )
        } else {
            format!("<span class='badge ok'>{}</span>", html_escape(&log.action))
        };

        let saved_str = if log.bytes_saved >= 1024 * 1024 {
            format!("{:.2} MB", log.bytes_saved as f64 / (1024.0 * 1024.0))
        } else if log.bytes_saved > 0 {
            format!("{:.1} KB", log.bytes_saved as f64 / 1024.0)
        } else {
            "-".to_string()
        };

        let client_ip_display = log
            .client_ip
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(html_escape)
            .unwrap_or_else(|| "-".to_string());

        let action_key = if log.action.starts_with("Blocked") {
            "blocked"
        } else if log.action.starts_with("Mocked") {
            "mocked"
        } else if log.action.contains("Direct") {
            "direct"
        } else if log.action.contains("Failed")
            || log.action.contains("407")
            || log.action.starts_with("Quarantined")
            || log.action.starts_with("Cooldown")
            || log.action.starts_with("Report Fail")
        {
            "error"
        } else {
            "proxied"
        };

        log_rows.push_str(&format!(
            r#"<tr data-log-row="1" data-log-action="{action_key}">
                <td style='white-space:nowrap;font-family:monospace;font-size:12px;color:#8b949e;'>{}</td>
                <td style='white-space:nowrap;font-family:monospace;font-size:12px;color:#79c0ff;'>{}</td>
                <td><span class='proto'>{}</span></td>
                <td style='max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' title='{}'><strong>{}</strong><br><span style='font-size:11px;color:#8b949e;'>{}</span></td>
                <td><span class='tag'>{}</span></td>
                <td>{}</td>
                <td title='Bandwidth saved (blocked/cached/direct), not upstream traffic used'><strong style='color:var(--green);'>{}</strong></td>
            </tr>"#,
            html_escape(&log.timestamp),
            client_ip_display,
            html_escape(&log.method),
            html_escape(&log.url),
            html_escape(&log.host),
            html_escape(&log.reason),
            html_escape(&log.category),
            action_badge,
            html_escape(&saved_str),
        ));
    }

    (logs_count, log_rows)
}
