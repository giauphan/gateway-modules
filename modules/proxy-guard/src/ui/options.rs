//! Quick-select `<select>` option collectors and HTML renderers for pools and tags.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

use crate::domain::{Rule, RuleAction, UpstreamProxy};
use crate::ui::html_escape;
use std::collections::BTreeMap;

/// Built-in pool and tag presets shown in exact order before dynamic values.
pub(super) const PRESET_POOL_TAG_OPTIONS: [&str; 5] = [
    "residential",
    "datacenter",
    "mobile",
    "static_isp",
    "static_ip",
];

/// Built-in sticky/dynamic username templates shown in Add/Edit proxy dropdowns.
pub(super) const PRESET_STICKY_TEMPLATES: [(&str, &str); 5] = [
    (
        "Bifrost / DataImpulse (-country-{country}-session-{session_id}-ttl-{ttl_secs})",
        "{base_user}-country-{country}-session-{session_id}-ttl-{ttl_secs}",
    ),
    (
        "Oxylabs / Smartproxy (-cc-{country}-sessid-{session_id}-sesstime-{ttl_mins})",
        "{base_user}-cc-{country}-sessid-{session_id}-sesstime-{ttl_mins}",
    ),
    (
        "BrightData (-country-{country}-session-{session_id})",
        "{base_user}-country-{country}-session-{session_id}",
    ),
    (
        "Evomi / IPRoyal (_country-{country}_session-{session_id}_lifetime-{ttl_mins}m)",
        "{base_user}_country-{country}_session-{session_id}_lifetime-{ttl_mins}m",
    ),
    (
        "Generic Session (-session-{session_id}-ttl-{ttl_secs})",
        "{base_user}-session-{session_id}-ttl-{ttl_secs}",
    ),
];

/// Collected, deduplicated, and sorted pool/tag option lists for dashboard dropdowns.
pub(super) struct PoolTagOptions {
    pub pools: Vec<String>,
    pub tags: Vec<String>,
    pub filter_items: Vec<String>,
}

/// Configuration for rendering a quick-select `<select>` paired with a custom `<input>`.
pub(super) struct QuickSelectSpec<'a> {
    pub select_id: &'a str,
    pub aria_label: &'a str,
    pub empty_label: &'a str,
    pub select_style: &'a str,
    pub input_id: &'a str,
    pub input_placeholder: &'a str,
    pub input_style: &'a str,
    pub callback_js: Option<&'a str>,
}

fn is_preset_or_default(value: &str, exclude_default: bool) -> bool {
    if exclude_default && value.eq_ignore_ascii_case("default") {
        return true;
    }
    PRESET_POOL_TAG_OPTIONS
        .iter()
        .any(|preset| preset.eq_ignore_ascii_case(value))
}

fn insert_unique_value(map: &mut BTreeMap<String, String>, raw: &str, exclude_default: bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_preset_or_default(trimmed, exclude_default) {
        return;
    }
    map.entry(trimmed.to_ascii_lowercase())
        .or_insert_with(|| trimmed.to_string());
}

/// Collects distinct dynamic pools and tags from registered proxies and routing rules.
pub(super) fn collect_pool_tag_options(
    proxies: &[UpstreamProxy],
    rules: &[Rule],
) -> PoolTagOptions {
    let mut pools_map = BTreeMap::new();
    let mut tags_map = BTreeMap::new();

    for proxy in proxies {
        if let Some(pool) = proxy.pool_name.as_deref() {
            insert_unique_value(&mut pools_map, pool, true);
        }
        for tag in &proxy.tags {
            insert_unique_value(&mut tags_map, tag, false);
        }
    }

    for rule in rules {
        if let RuleAction::RoutePool(ref pool) = rule.action {
            insert_unique_value(&mut pools_map, pool, true);
        }
    }

    let mut filter_map = BTreeMap::new();
    for (k, v) in &pools_map {
        filter_map.entry(k.clone()).or_insert_with(|| v.clone());
    }
    for (k, v) in &tags_map {
        filter_map.entry(k.clone()).or_insert_with(|| v.clone());
    }

    PoolTagOptions {
        pools: pools_map.into_values().collect(),
        tags: tags_map.into_values().collect(),
        filter_items: filter_map.into_values().collect(),
    }
}

/// Rendered `<select>` + `<input>` pairs for the dashboard Add/Edit proxy forms.
pub(super) struct DashboardQuickSelects {
    pub edit_pool: String,
    pub edit_tags: String,
    pub add_pool: String,
    pub add_tag: String,
}

/// Renders presets + escaped dynamic `<option>` tags + `Custom...` (`__custom__`).
pub(super) fn render_quick_select(spec: &QuickSelectSpec<'_>, extra_items: &[String]) -> String {
    let mut options_html = String::with_capacity(256);
    for preset in PRESET_POOL_TAG_OPTIONS {
        options_html.push_str("<option value=\"");
        options_html.push_str(preset);
        options_html.push_str("\">");
        options_html.push_str(preset);
        options_html.push_str("</option>");
    }
    for item in extra_items {
        let escaped = html_escape(item);
        options_html.push_str("<option value=\"");
        options_html.push_str(&escaped);
        options_html.push_str("\">");
        options_html.push_str(&escaped);
        options_html.push_str("</option>");
    }

    let onchange_attr = match spec.callback_js {
        Some(cb) => format!(
            "onQuickSelectChange('{}', '{}', {cb})",
            spec.select_id, spec.input_id
        ),
        None => format!(
            "onQuickSelectChange('{}', '{}')",
            spec.select_id, spec.input_id
        ),
    };
    let oninput_attr = match spec.callback_js {
        Some(cb) => format!(" oninput=\"{cb}()\""),
        None => String::new(),
    };

    format!(
        r#"<select id="{}" aria-label="{}" onchange="{onchange_attr}" style="{}"><option value="">{}</option>{options_html}<option value="__custom__">Custom...</option></select><input type="text" id="{}" placeholder="{}"{oninput_attr} style="display:none;{}">"#,
        spec.select_id,
        html_escape(spec.aria_label),
        spec.select_style,
        html_escape(spec.empty_label),
        spec.input_id,
        html_escape(spec.input_placeholder),
        spec.input_style,
    )
}

/// Renders a sticky/dynamic username template `<select>` preset picker paired with a custom `<input>`.
pub(super) fn render_sticky_template_select(
    select_id: &str,
    input_id: &str,
    aria_label: &str,
) -> String {
    let mut options_html = String::with_capacity(512);
    for (label, value) in PRESET_STICKY_TEMPLATES {
        let escaped_val = html_escape(value);
        let escaped_lbl = html_escape(label);
        options_html.push_str("<option value=\"");
        options_html.push_str(&escaped_val);
        options_html.push_str("\">");
        options_html.push_str(&escaped_lbl);
        options_html.push_str("</option>");
    }
    format!(
        r#"<select id="{select_id}" aria-label="{}" onchange="onStickyTemplateSelectChange('{select_id}', '{input_id}')" style="flex:2;min-width:220px;"><option value="">Template: Auto / None</option>{options_html}<option value="__custom__">Custom template...</option></select><input type="text" id="{input_id}" oninput="syncStickyTemplatePreview('{select_id}', '{input_id}')" placeholder="Optional template (e.g. {{base_user}}-country-{{country}}-session-{{session_id}}-ttl-{{ttl_secs}})" style="display:none;flex:3;min-width:260px;"><span id="{input_id}Preview" class="sticky-tmpl-preview" role="status" aria-live="polite"></span>"#,
        html_escape(aria_label),
    )
}

/// Renders the `#editProxyModal` block with quick-select pool and tag dropdowns.
pub(super) fn render_edit_proxy_modal(edit_pool_select: &str, edit_tag_select: &str) -> String {
    let edit_sticky_template_select = render_sticky_template_select(
        "editProxyStickyTemplateSelect",
        "editProxyStickyTemplate",
        "Edit proxy sticky template",
    );
    format!(
        r##"    <div id="editProxyModal" style="display:none;padding:16px;border-top:1px solid var(--border);background:var(--surface-2);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap;">
        <strong style="font-size:14px;color:var(--title);">✏️ Edit Proxy Record</strong>
        <span id="editProxyTargetLabel" class="muted" style="font-size:12px;font-family:monospace;"></span>
      </div>
      <input type="hidden" id="editProxyId">
      <div class="row-flex" style="margin-bottom:8px;">
        <input type="text" id="editProxyName" placeholder="Display name" style="flex:2;min-width:180px;">
        {edit_pool_select}
        <select id="editProxyProtocol" aria-label="Edit proxy protocol" style="max-width:110px;">
          <option value="http">http</option>
          <option value="https">https</option>
          <option value="socks5">socks5</option>
        </select>
        <input type="text" id="editProxyCountry" placeholder="Country (e.g. US)" oninput="onEditProxyCountryInput()" style="max-width:125px;">
        <select id="editProxyRegion" aria-label="Edit proxy region (no fixed country)" onchange="onEditProxyRegionChange()" style="max-width:175px;">
          <option value="">Region: None</option>
          <option value="NA">🌐 NA (Region-Only)</option>
          <option value="EU">🌐 EU (Region-Only)</option>
          <option value="AS">🌐 AS (Region-Only)</option>
          <option value="SA">🌐 SA (Region-Only)</option>
          <option value="OC">🌐 OC (Region-Only)</option>
          <option value="AF">🌐 AF (Region-Only)</option>
          <option value="ME">🌐 ME (Region-Only)</option>
        </select>
      </div>
      <div class="row-flex" style="margin-bottom:8px;">
        <input type="text" id="editProxyHost" placeholder="Server address" style="flex:2;min-width:190px;">
        <input type="number" id="editProxyPort" min="1" max="65535" placeholder="Port" style="max-width:120px;">
        <input type="text" id="editProxyAccount" placeholder="Account (username)" style="flex:1;min-width:150px;">
        <input type="password" id="editProxyPassword" placeholder="New password (blank keeps current)" style="flex:1;min-width:190px;">
      </div>
      <div class="row-flex" style="margin-bottom:8px;align-items:center;">
        <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:6px;cursor:pointer;white-space:nowrap;">
          <input type="checkbox" id="editProxyStickyEnabled" style="width:auto;margin:0;"> Sticky / Dynamic Template
        </label>
        {edit_sticky_template_select}
        <input type="number" id="editProxyStickyTtl" min="60" max="86400" value="900" placeholder="TTL (s)" style="max-width:110px;">
      </div>
      <div class="row-flex" style="align-items:center;justify-content:space-between;">
        <div class="row-flex" style="gap:12px;flex:1;">
          {edit_tag_select}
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
    <div id="batchEditProxyModal" style="display:none;margin-top:14px;border:1px solid var(--border);border-radius:8px;padding:12px;background:var(--surface-2);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <strong style="font-size:13px;color:var(--title);">🔑 Batch Update Selected Proxies: <span id="batchEditCountLabel">0</span> selected</strong>
        <button class="btn btn-secondary btn-sm" type="button" onclick="closeBatchEditProxyModal()">✕ Close</button>
      </div>
      <div class="row-flex" style="margin-bottom:8px;">
        <select id="batchEditProxyProtocol" aria-label="Batch protocol" style="max-width:155px;">
          <option value="">Protocol: Keep</option>
          <option value="http">http</option>
          <option value="https">https</option>
          <option value="socks5">socks5</option>
        </select>
        <input type="number" id="batchEditProxyPort" min="1" max="65535" placeholder="Port (blank = keep)" style="max-width:150px;">
        <input type="password" id="batchEditProxyPassword" placeholder="New Password (blank = keep)" style="flex:1;min-width:190px;">
        <input type="text" id="batchEditProxyAccount" placeholder="New Account (blank = keep)" style="flex:1;min-width:170px;">
      </div>
      <div class="row-flex" style="margin-bottom:8px;">
        <input type="text" id="batchEditProxyCountry" placeholder="Country ISO (e.g. GB, US; blank = keep)" style="max-width:190px;">
        <select id="batchEditProxyRegion" aria-label="Batch region" style="max-width:190px;">
          <option value="">Region: Keep</option>
          <option value="NA">🌐 NA (Region-Only)</option>
          <option value="EU">🌐 EU (Region-Only)</option>
          <option value="AS">🌐 AS (Region-Only)</option>
          <option value="SA">🌐 SA (Region-Only)</option>
          <option value="OC">🌐 OC (Region-Only)</option>
          <option value="AF">🌐 AF (Region-Only)</option>
          <option value="ME">🌐 ME (Region-Only)</option>
          <option value="CLEAR">Clear Region</option>
        </select>
        <input type="text" id="batchEditProxyPool" placeholder="Pool Name (blank = keep)" style="max-width:170px;">
        <input type="text" id="batchEditProxyTags" placeholder="Tags (comma-separated; blank = keep)" style="flex:1;min-width:170px;">
        <input type="number" id="batchEditProxyWeight" min="1" max="1000" placeholder="Weight (blank = keep)" style="max-width:140px;">
      </div>
      <div style="margin-bottom:8px;">
        <textarea id="batchEditPerRecordLines" rows="3" placeholder="Optional per-record updates (1 per line): id|password OR id|account|password (overrides shared password/account per ID)" style="width:100%;font-size:12px;font-family:monospace;"></textarea>
      </div>
      <div class="row-flex" style="align-items:center;justify-content:space-between;">
        <div class="row-flex" style="gap:12px;flex:1;">
          <select id="batchEditProxyEnabled" aria-label="Batch enabled state" style="max-width:190px;">
            <option value="">Enabled: Keep unchanged</option>
            <option value="true">Enabled: True</option>
            <option value="false">Enabled: False</option>
          </select>
          <label class="muted" style="font-size:13px;display:flex;align-items:center;gap:6px;cursor:pointer;">
            <input type="checkbox" id="batchEditProxyResetHealth" style="width:auto;margin:0;"> Clear failure/quarantine
          </label>
        </div>
        <div class="row-flex" style="gap:8px;">
          <button class="btn btn-sm" type="button" onclick="submitBatchEditProxies()">Apply to Selected</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="closeBatchEditProxyModal()">Cancel</button>
        </div>
      </div>
    </div>"##
    )
}

/// Renders all four quick-select pairs used by the Edit Proxy modal and Add Proxy form.
pub(super) fn render_dashboard_quick_selects(opts: &PoolTagOptions) -> DashboardQuickSelects {
    DashboardQuickSelects {
        edit_pool: render_quick_select(
            &QuickSelectSpec {
                select_id: "editProxyPoolSelect",
                aria_label: "Edit proxy pool",
                empty_label: "Pool: Default (blank)",
                select_style: "flex:1;min-width:150px;",
                input_id: "editProxyPool",
                input_placeholder: "Custom pool (blank = default)",
                input_style: "flex:1;min-width:140px;",
                callback_js: None,
            },
            &opts.pools,
        ),
        edit_tags: render_quick_select(
            &QuickSelectSpec {
                select_id: "editProxyTagSelect",
                aria_label: "Edit proxy tag",
                empty_label: "Tags: None",
                select_style: "flex:1;min-width:160px;",
                input_id: "editProxyTags",
                input_placeholder: "Custom tags (comma-separated, e.g. surfshark, residential)",
                input_style: "flex:1;min-width:220px;",
                callback_js: None,
            },
            &opts.tags,
        ),
        add_pool: render_quick_select(
            &QuickSelectSpec {
                select_id: "proxyPoolSelect",
                aria_label: "Add proxy pool",
                empty_label: "Pool: Default",
                select_style: "max-width:210px;",
                input_id: "proxyPoolName",
                input_placeholder: "Custom pool...",
                input_style: "max-width:200px;",
                callback_js: None,
            },
            &opts.pools,
        ),
        add_tag: render_quick_select(
            &QuickSelectSpec {
                select_id: "proxyTagSelect",
                aria_label: "Add proxy tag",
                empty_label: "Tag: None",
                select_style: "max-width:190px;",
                input_id: "proxyTag",
                input_placeholder: "Custom tag...",
                input_style: "max-width:180px;",
                callback_js: None,
            },
            &opts.tags,
        ),
    }
}
