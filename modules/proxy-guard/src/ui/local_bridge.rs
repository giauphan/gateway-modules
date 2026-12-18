//! Dashboard UI Panel for Mihomo (Clash Meta / Hysteria2) & Gost Local Rotating Bridges.
//!
//! Clean Architecture: Presentation Layer (`ui::local_bridge`).

use super::html_escape;
use crate::local_bridge::runtime::get_bridges_status;
use crate::service::ProxyGuardService;

pub fn render_local_bridge_panel(service: &ProxyGuardService) -> String {
    let status = get_bridges_status(service);
    let host_arch = html_escape(status["host_arch"].as_str().unwrap_or("unknown"));

    let m = &status["mihomo"];
    let m_running = m["running"].as_bool().unwrap_or(false);
    let m_port = m["mixed_port"].as_u64().unwrap_or(7890);
    let m_base_port = m["per_node_base_port"].as_u64().unwrap_or(27901);
    let m_mode = m["register_mode"].as_str().unwrap_or("per_node");
    let m_pool = html_escape(m["pool_name"].as_str().unwrap_or("static_ip"));
    let m_dedup = m["deduplicate_by_ip"].as_bool().unwrap_or(true);
    let m_rr = m["round_robin_group"].as_bool().unwrap_or(true);
    let m_nodes = m["unique_nodes_in_config"].as_u64().unwrap_or(0);
    let m_reg_count = m["registered_in_pool_count"].as_u64().unwrap_or(0);
    let m_sub_masked = m["subscription_url_masked"]
        .as_str()
        .map(|s| format!(" &middot; Sub: <code>{}</code>", html_escape(s)))
        .unwrap_or_default();
    let m_badge = if m_running {
        format!("<span class='badge ok'>Running (:{m_port})</span>")
    } else {
        format!("<span class='badge warn'>Stopped (:{m_port})</span>")
    };
    let m_bin_note = if m["bin_ready"].as_bool().unwrap_or(false) {
        format!("<span class='badge ok'>Binary OK ({host_arch})</span>")
    } else {
        let hint = html_escape(
            m["bin_check_error"]
                .as_str()
                .unwrap_or("mihomo binary not installed yet"),
        );
        format!("<span class='badge warn' title='{hint}'>No native {host_arch} binary</span>")
    };

    let g = &status["gost"];
    let g_running = g["running"].as_bool().unwrap_or(false);
    let g_port = g["port"].as_u64().unwrap_or(1080);
    let g_pool = html_escape(g["pool_name"].as_str().unwrap_or("static_ip"));
    let g_reg_count = g["registered_in_pool_count"].as_u64().unwrap_or(0);
    let g_badge = if g_running {
        format!("<span class='badge ok'>Running (:{g_port})</span>")
    } else {
        format!("<span class='badge warn'>Stopped (:{g_port})</span>")
    };

    let sel = |target: &str| if m_mode == target { "selected" } else { "" };
    let chk = |flag: bool| if flag { "checked" } else { "" };

    format!(
        r#"<div id="local-bridges" style="border:1px solid var(--border);border-radius:8px;padding:14px;margin-bottom:16px;background:var(--surface-2);">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
        <div>
          <div style="font-size:14px;font-weight:700;color:var(--title);">⚡ Mihomo (Clash Meta / Hysteria2) &amp; Gost Local Rotating Bridges</div>
          <div class="muted" style="font-size:12px;">Zero-hardcode Clash subscription / <code>mihomo_backup.zip</code> / <code>config.yaml</code> optimizer (auto <code>load-balance round-robin</code>, duplicate-IP filter, ISO country tags) &amp; <code>gost.yaml</code> pool bridge.</div>
        </div>
        <div class="row-flex" style="gap:6px;">
          {m_badge} {m_bin_note}
          <span class="muted" style="font-size:12px;">{m_nodes} unique nodes &middot; {m_reg_count} in pool{m_sub_masked}</span>
        </div>
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px;">
        <div style="border:1px solid var(--border);border-radius:6px;padding:10px;background:rgba(13,17,23,0.45);">
          <div style="font-size:12px;font-weight:600;color:#79c0ff;margin-bottom:8px;">1. Mihomo / Clash Meta (Hysteria2 &middot; <code>127.0.0.1:{m_port}</code>)</div>
          <div class="row-flex" style="margin-bottom:8px;">
            <input type="text" id="mihomoSubUrl" placeholder="Clash Subscription URL (https://.../sub/...?clash=1) — leave blank to use saved/ZIP/config" style="flex:2;min-width:210px;font-size:12px;">
          </div>
          <div class="row-flex" style="margin-bottom:8px;align-items:center;">
            <label class="muted" style="font-size:12px;white-space:nowrap;">Or Backup <code>.zip</code>:</label>
            <input type="file" id="mihomoZipFile" accept=".zip" style="flex:1;font-size:12px;">
            <input type="text" id="mihomoWorkDir" placeholder="Work dir (optional, e.g. ~/mihomo)" style="flex:1;min-width:140px;font-size:12px;">
          </div>
          <div class="row-flex" style="margin-bottom:8px;">
            <input type="number" id="mihomoMixedPort" min="1" max="65535" value="{m_port}" title="Mihomo rotating mixed-port" style="max-width:95px;font-size:12px;">
            <input type="number" id="mihomoBasePort" min="1025" max="65000" value="{m_base_port}" title="Base port for per-node country-tagged listeners" style="max-width:105px;font-size:12px;">
            <select id="mihomoRegMode" aria-label="Mihomo pool registration mode" style="flex:1;min-width:165px;font-size:12px;">
              <option value="per_node" {sel_pn}>Per-Node Country Ports (US/JP/SG...)</option>
              <option value="rotating_port" {sel_rp}>Single Rotating Port (:{m_port})</option>
              <option value="both" {sel_bo}>Both (Per-Node + Rotating :{m_port})</option>
              <option value="none" {sel_no}>Config / Daemon Only (No Pool Sync)</option>
            </select>
            <input type="text" id="mihomoPoolName" value="{m_pool}" placeholder="Pool (static_ip)" style="max-width:115px;font-size:12px;">
          </div>
          <div class="row-flex" style="margin-bottom:8px;gap:12px;flex-wrap:wrap;">
            <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:5px;cursor:pointer;">
              <input type="checkbox" id="mihomoRoundRobinChk" {chk_rr} style="width:auto;margin:0;"> Load-Balance Round-Robin
            </label>
            <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:5px;cursor:pointer;">
              <input type="checkbox" id="mihomoDedupChk" {chk_dd} style="width:auto;margin:0;"> Filter Duplicate IPs
            </label>
            <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:5px;cursor:pointer;">
              <input type="checkbox" id="mihomoStartDaemonChk" checked style="width:auto;margin:0;"> Start/Restart Daemon
            </label>
          </div>
          <details style="margin-bottom:8px;font-size:12px;">
            <summary class="muted" style="cursor:pointer;">Paste inline <code>config.yaml</code> (optional)</summary>
            <textarea id="mihomoInlineYaml" placeholder="Paste Clash/Mihomo config.yaml here..." style="margin-top:6px;min-height:70px;font-size:11px;"></textarea>
          </details>
          <div class="row-flex" style="gap:6px;flex-wrap:wrap;">
            <button type="button" class="btn btn-sm" onclick="applyMihomoBridge(false, this)">⚡ Apply &amp; Sync Mihomo</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="applyMihomoBridge(true, this)" title="Register already-running 127.0.0.1:7890 without rewriting config">🔌 Attach Port</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="testLocalBridgeRotation('mihomo', this)">🧪 Test 3x IP</button>
            <button type="button" class="btn btn-del btn-sm" onclick="stopLocalBridge('mihomo', this)">⏹ Stop</button>
          </div>
        </div>

        <div style="border:1px solid var(--border);border-radius:6px;padding:10px;background:rgba(13,17,23,0.45);">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
            <span style="font-size:12px;font-weight:600;color:#79c0ff;">2. Gost Rotating HAR Bridge (<code>127.0.0.1:{g_port}</code>)</span>
            <span>{g_badge} <span class="muted" style="font-size:11px;">&middot; {g_reg_count} in pool</span></span>
          </div>
          <div class="row-flex" style="margin-bottom:8px;">
            <input type="number" id="gostPort" min="1" max="65535" value="{g_port}" placeholder="Port (1080)" style="max-width:105px;font-size:12px;">
            <input type="text" id="gostConfigPath" placeholder="gost.yaml path (optional, e.g. ~/gost.yaml)" style="flex:1;min-width:160px;font-size:12px;">
            <input type="text" id="gostPoolName" value="{g_pool}" placeholder="Pool (static_ip)" style="max-width:115px;font-size:12px;">
          </div>
          <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:5px;cursor:pointer;margin-bottom:8px;">
            <input type="checkbox" id="gostStartDaemonChk" checked style="width:auto;margin:0;"> Start/Restart <code>gost -C gost.yaml</code>
          </label>
          <details style="margin-bottom:8px;font-size:12px;">
            <summary class="muted" style="cursor:pointer;">Paste inline <code>gost.yaml</code> (optional)</summary>
            <textarea id="gostInlineYaml" placeholder="services:&#10;  - name: service-0&#10;    addr: &quot;127.0.0.1:1080&quot;..." style="margin-top:6px;min-height:70px;font-size:11px;"></textarea>
          </details>
          <div class="row-flex" style="gap:6px;flex-wrap:wrap;">
            <button type="button" class="btn btn-sm" onclick="applyGostBridge(false, this)">⚡ Apply &amp; Sync Gost</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="applyGostBridge(true, this)" title="Register already-running 127.0.0.1:1080 without rewriting gost.yaml">🔌 Attach Port</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="testLocalBridgeRotation('gost', this)">🧪 Test 3x IP</button>
            <button type="button" class="btn btn-del btn-sm" onclick="stopLocalBridge('gost', this)">⏹ Stop</button>
          </div>
        </div>
      </div>

      <div id="localBridgeResult" style="display:none;margin-top:10px;padding:10px;border:1px solid var(--border);border-radius:6px;background:#0d1117;font-size:12px;white-space:pre-wrap;font-family:monospace;"></div>
    </div>"#,
        sel_pn = sel("per_node"),
        sel_rp = sel("rotating_port"),
        sel_bo = sel("both"),
        sel_no = sel("none"),
        chk_rr = chk(m_rr),
        chk_dd = chk(m_dedup),
    )
}
