//! Split-Routing, Active Custom Rules Table, Whitelist & Cost/Cache Controls.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

use crate::domain::{DefaultRoute, Rule, RuleAction, RuleCategory};
use crate::ports::RuleManagementPort;
use crate::service::ProxyGuardService;
use crate::ui::{default_route_label, html_escape};

fn category_enabled(rules: &[Rule], cat: RuleCategory) -> bool {
    rules.iter().any(|r| r.category == cat && r.enabled)
}

fn action_badge(action: &RuleAction) -> String {
    match action {
        RuleAction::RoutePool(pool) => {
            format!(
                "<span class='badge info'>Pool: {}</span>",
                html_escape(pool)
            )
        }
        RuleAction::BypassDirect => "<span class='badge ok'>Direct (0 GB)</span>".to_string(),
        RuleAction::ForwardUpstream => "<span class='badge info'>Upstream</span>".to_string(),
        RuleAction::Block204 | RuleAction::BlockEmptyJson | RuleAction::Block403 => {
            "<span class='badge err'>Block</span>".to_string()
        }
        RuleAction::MockScript | RuleAction::MockPixel => {
            "<span class='badge warn'>Mock</span>".to_string()
        }
    }
}

pub(super) fn render_routing_section(
    service: &ProxyGuardService,
    rules: &[Rule],
    default_route: &DefaultRoute,
    cost_per_gb: f64,
) -> String {
    let checked_attr = |cond: bool| if cond { "checked" } else { "" };
    let chk_analytics = checked_attr(category_enabled(rules, RuleCategory::Analytics));
    let chk_ads = checked_attr(category_enabled(rules, RuleCategory::Advertising));
    let chk_telemetry = checked_attr(category_enabled(rules, RuleCategory::Telemetry));
    let chk_media = checked_attr(category_enabled(rules, RuleCategory::HeavyMedia));
    let chk_fonts = checked_attr(category_enabled(rules, RuleCategory::Font));

    let cache_cfg = service.http_cache().config();
    let chk_http_cache = checked_attr(cache_cfg.enabled);
    let default_route_str = html_escape(&default_route_label(default_route));
    let whitelist = service.get_whitelist();

    let custom_rules: Vec<&Rule> = rules
        .iter()
        .filter(|r| {
            r.category == RuleCategory::Custom
                || matches!(
                    r.action,
                    RuleAction::RoutePool(_) | RuleAction::BypassDirect
                )
        })
        .collect();

    let mut rule_rows = String::with_capacity((custom_rules.len() + whitelist.len()) * 220);
    for r in &custom_rules {
        let eid = html_escape(&r.id);
        let epat = html_escape(&r.pattern);
        let ename = html_escape(&r.name);
        let badge = action_badge(&r.action);
        let state_badge = if r.enabled {
            "<span class='badge ok'>Active</span>"
        } else {
            "<span class='badge warn'>Paused</span>"
        };
        let next_en = if r.enabled { "false" } else { "true" };
        let toggle_label = if r.enabled { "Pause" } else { "Enable" };
        rule_rows.push_str(&format!(
            r#"<tr data-rule-row="1">
  <td><code>{epat}</code><div class="muted" style="font-size:11px;">{ename}</div></td>
  <td>{badge}</td>
  <td>{state_badge}</td>
  <td style="white-space:nowrap;">
    <button type="button" class="btn btn-secondary btn-sm" data-rule-id="{eid}" data-next-enabled="{next_en}" onclick="toggleSingleRule(this.dataset.ruleId, this.dataset.nextEnabled === 'true')">{toggle_label}</button>
    <button type="button" class="btn btn-sm btn-del" data-rule-id="{eid}" onclick="removeSingleRule(this.dataset.ruleId)">Remove</button>
  </td>
</tr>"#
        ));
    }
    for wl in &whitelist {
        let ewl = html_escape(wl);
        rule_rows.push_str(&format!(
            r#"<tr data-rule-row="1">
  <td><code>{ewl}</code><div class="muted" style="font-size:11px;">Explicit Whitelist Domain</div></td>
  <td><span class="badge info">Whitelist (Upstream)</span></td>
  <td><span class="badge ok">Active</span></td>
  <td style="white-space:nowrap;">
    <button type="button" class="btn btn-sm btn-del" data-wl-domain="{ewl}" onclick="removeWhitelistDomain(this.dataset.wlDomain)">Remove</button>
  </td>
</tr>"#
        ));
    }
    if rule_rows.is_empty() {
        rule_rows = r#"<tr><td colspan="4" class="muted" style="text-align:center;padding:14px;">No custom split-routing rules or whitelist domains configured yet.</td></tr>"#.to_string();
    }

    let custom_count = custom_rules.len() + whitelist.len();

    format!(
        r##"  <section id="routing" class="form-box">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:10px;">
      <h3 style="margin:0;">🔀 Split-Routing &amp; Filter Rules</h3>
      <span class="muted" style="font-size:12px;">Default fallback: <strong>{default_route_str}</strong> &middot; {custom_count} custom rule(s)</span>
    </div>
    <div class="row-flex" style="margin-bottom:14px;">
      <label class="toggle-chip"><input type="checkbox" {chk_analytics} onchange="toggleCategory('block_analytics', this.checked)"> Block Analytics</label>
      <label class="toggle-chip"><input type="checkbox" {chk_ads} onchange="toggleCategory('block_ads', this.checked)"> Block Ads</label>
      <label class="toggle-chip"><input type="checkbox" {chk_telemetry} onchange="toggleCategory('block_telemetry', this.checked)"> Block Telemetry</label>
      <label class="toggle-chip"><input type="checkbox" {chk_media} onchange="toggleCategory('block_media', this.checked)"> Block Heavy Media</label>
      <label class="toggle-chip"><input type="checkbox" {chk_fonts} onchange="toggleCategory('block_fonts', this.checked)"> Block Fonts</label>
      <label class="toggle-chip"><input type="checkbox" {chk_http_cache} onchange="toggleHttpCache(this.checked)"> HTTP Cache (GET/HEAD)</label>
    </div>
    <div class="row-flex">
      <input type="text" id="ruleDomain" placeholder="Domain (e.g. services.domain.example or *.cdn.example.com)" style="flex:2;min-width:220px;">
      <select id="ruleAction" onchange="toggleRulePoolInput()" style="flex:1;min-width:170px;">
        <option value="pool">Route to Pool</option>
        <option value="direct">Direct Bypass (0 GB)</option>
        <option value="block">Block (Reject)</option>
        <option value="whitelist">Whitelist (Upstream)</option>
      </select>
      <input type="text" id="rulePool" placeholder="Pool name (e.g. residential)" style="flex:1;min-width:160px;">
      <button type="button" class="btn btn-sm" onclick="submitQuickRule()">Save Rule</button>
    </div>
    <div class="sub-card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
        <strong style="font-size:13px;color:var(--title);">Active Custom Rules &amp; Whitelist ({custom_count})</strong>
        <input type="text" id="ruleSearch" oninput="filterRules()" placeholder="Filter rules or domains..." style="width:220px;padding:4px 8px;font-size:12px;">
      </div>
      <div style="max-height:240px;overflow-y:auto;border:1px solid var(--border);border-radius:6px;">
        <table id="customRulesTable">
          <thead>
            <tr>
              <th>Pattern / Domain</th>
              <th>Route Action</th>
              <th>State</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>{rule_rows}</tbody>
        </table>
      </div>
    </div>
    <div class="sub-card row-flex" style="justify-content:space-between;">
      <div class="row-flex" style="gap:8px;">
        <span class="muted" style="font-size:12px;">Rate ($/GB):</span>
        <input type="number" id="costPerGbInput" value="{cost_per_gb:.2}" step="0.1" min="0" style="width:88px;padding:4px 8px;font-size:12px;">
        <button type="button" class="btn btn-secondary btn-sm" onclick="saveCostRate()">Save Rate</button>
      </div>
      <div class="row-flex" style="gap:8px;">
        <span class="muted" style="font-size:12px;">Cache TTL (s):</span>
        <input type="number" id="cacheTtlInput" value="{}" min="10" style="width:88px;padding:4px 8px;font-size:12px;">
        <span class="muted" style="font-size:12px;">Max entries:</span>
        <input type="number" id="cacheMaxInput" value="{}" min="16" style="width:88px;padding:4px 8px;font-size:12px;">
        <button type="button" class="btn btn-secondary btn-sm" onclick="saveCacheSettings()">Save Cache</button>
        <button type="button" class="btn btn-secondary btn-sm" onclick="clearHttpCache()">🧹 Clear Cache</button>
      </div>
    </div>
  </section>"##,
        cache_cfg.default_ttl_secs, cache_cfg.max_entries
    )
}
