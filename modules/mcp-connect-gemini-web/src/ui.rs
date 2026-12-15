//! Interface Adapter: Self-contained zero-CDN HTML Dashboard for `/custom/mcp-connect-gemini-web/ui`.

use crate::domain::{mask_secret_preview, BridgeConfig, MODULE_ID, SERVICE_NAME};

const DASHBOARD_STYLE: &str = r"
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --ok:#3fb950; --danger:#f85149; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:24px; }
  .wrap { max-width:960px; margin:0 auto; display:grid; gap:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px 20px; }
  h1 { margin:0 0 6px; font-size:1.35rem; }
  h2 { margin:0 0 10px; font-size:1.05rem; color:var(--accent); }
  .muted { color:var(--muted); font-size:0.9rem; }
  .kv { display:grid; grid-template-columns:200px 1fr; gap:8px 12px; font-size:0.92rem; }
  code, pre { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; background:#0b0f14; border:1px solid var(--border); border-radius:6px; }
  code { padding:2px 6px; font-size:0.86rem; }
  pre { padding:12px; overflow:auto; margin:8px 0 0; font-size:0.82rem; white-space:pre-wrap; max-height:240px; }
  .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-top:10px; }
  input { background:#0b0f14; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 10px; flex:1; min-width:200px; }
  button { background:var(--accent); color:#0d1117; border:none; border-radius:6px; padding:8px 14px; font-weight:600; cursor:pointer; }
  button.secondary { background:#21262d; color:var(--text); border:1px solid var(--border); }
  button.danger { background:rgba(248,81,73,0.18); color:var(--danger); border:1px solid rgba(248,81,73,0.45); }
  button:hover { opacity:0.9; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.78rem; background:rgba(63,185,80,0.16); color:var(--ok); border:1px solid rgba(63,185,80,0.4); }
  .badge.stopped { background:rgba(139,148,158,0.14); color:var(--muted); border-color:var(--border); }
  .urlbox { margin-top:10px; padding:10px 12px; background:#0b0f14; border:1px solid var(--border); border-radius:6px; display:flex; gap:10px; align-items:center; justify-content:space-between; }
  .urlbox code { border:none; padding:0; word-break:break-all; }
";

const DASHBOARD_SCRIPT: &str = r"
let lastCopyUrl = '';
function renderCfStatus(data) {
  const badge = document.getElementById('cfBadge');
  const urlEl = document.getElementById('cfUrl');
  const logsEl = document.getElementById('cfLogs');
  if (data.running) {
    badge.textContent = 'Running (' + (data.mode || 'quick') + ', pid ' + data.pid + ')';
    badge.className = 'badge';
  } else {
    badge.textContent = data.cloudflared_available ? 'Stopped' : 'cloudflared not found';
    badge.className = 'badge stopped';
  }
  lastCopyUrl = data.gemini_mcp_url || data.gemini_mcp_url_masked || data.public_url || '';
  urlEl.textContent = lastCopyUrl || 'Start tunnel to generate a Gemini Web MCP HTTPS URL...';
  const lines = [];
  if (data.last_error) lines.push('ERROR: ' + data.last_error);
  if (Array.isArray(data.recent_logs) && data.recent_logs.length) {
    lines.push(...data.recent_logs);
  } else {
    lines.push('cloudflared: ' + (data.cloudflared_bin || 'cloudflared') + ' (available=' + !!data.cloudflared_available + ')');
  }
  logsEl.textContent = lines.join('\n');
}
async function refreshCf(reveal) {
  try {
    const res = await fetch(prefix + '/cloudflare/status' + (reveal ? '?reveal=1' : ''));
    renderCfStatus(await res.json());
  } catch (err) {
    document.getElementById('cfLogs').textContent = 'Error: ' + err;
  }
}
document.getElementById('cfStartBtn').addEventListener('click', async () => {
  document.getElementById('cfLogs').textContent = 'Starting local HTTP server + cloudflared tunnel (waiting up to 15s for URL)...';
  try {
    const payload = {};
    const token = document.getElementById('cfToken').value.trim();
    const host = document.getElementById('cfHost').value.trim();
    if (token) payload.tunnel_token = token;
    if (host) payload.public_hostname = host;
    const res = await fetch(prefix + '/cloudflare/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    renderCfStatus(await res.json());
  } catch (err) {
    document.getElementById('cfLogs').textContent = 'Error: ' + err;
  }
});
document.getElementById('cfStopBtn').addEventListener('click', async () => {
  try {
    const res = await fetch(prefix + '/cloudflare/stop', { method: 'POST' });
    renderCfStatus(await res.json());
  } catch (err) {
    document.getElementById('cfLogs').textContent = 'Error: ' + err;
  }
});
document.getElementById('cfRefreshBtn').addEventListener('click', () => refreshCf(true));
document.getElementById('cfCopyBtn').addEventListener('click', async () => {
  if (!lastCopyUrl) return;
  try {
    await navigator.clipboard.writeText(lastCopyUrl);
    document.getElementById('cfCopyBtn').textContent = 'Copied!';
    setTimeout(() => { document.getElementById('cfCopyBtn').textContent = 'Copy URL'; }, 1500);
  } catch (_) {}
});
document.getElementById('checkBtn').addEventListener('click', async () => {
  const out = document.getElementById('out');
  const workdir = document.getElementById('workdir').value.trim();
  out.textContent = 'Running agy_server_status...';
  try {
    const args = workdir ? { workdir } : {};
    const res = await fetch(prefix + '/tools/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'agy_server_status', arguments: args })
    });
    const data = await res.json();
    const text = data && data.content && data.content[0] && data.content[0].text;
    out.textContent = text || JSON.stringify(data, null, 2);
  } catch (err) {
    out.textContent = 'Error: ' + err;
  }
});
refreshCf(true);
";

/// Renders the embedded dashboard HTML showing bridge status, local Cloudflare Tunnel controls,
/// Gemini Web `DevMode` setup, and interactive `agy_server_status` diagnostics.
#[must_use]
pub fn render_dashboard_html(mount_prefix: &str, cfg: &BridgeConfig, secret: &str) -> String {
    let prefix = mount_prefix.trim_end_matches('/');
    let masked = mask_secret_preview(secret);
    let version = env!("CARGO_PKG_VERSION");

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>MCP Connect Gemini Web — {SERVICE_NAME} v{version}</title>
<style>{DASHBOARD_STYLE}</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>🔌 MCP Connect Gemini Web <span class="badge">Rust Native v{version}</span></h1>
    <div class="muted">MCP Streamable HTTP (2025-03-26 → 2025-11-25) bridge wrapping Antigravity CLI (<code>agy -p</code>) with built-in local Cloudflare Tunnel for Google Gemini Web Connected Apps.</div>
  </div>
  <div class="card">
    <h2>☁️ Local Cloudflare Tunnel (Gemini Web HTTPS) <span id="cfBadge" class="badge stopped">Checking...</span></h2>
    <div class="muted">Starts a local <code>cloudflared</code> tunnel forwarding HTTPS directly to <code>http://{host}:{port}</code>. Leave token blank for a zero-account Quick Tunnel (<code>*.trycloudflare.com</code>).</div>
    <div class="row">
      <input id="cfToken" type="password" placeholder="Optional Named Tunnel token (leave blank for Quick Tunnel)" />
      <input id="cfHost" type="text" placeholder="Optional custom hostname (e.g. mcp.example.com)" value="{cf_hostname}" />
    </div>
    <div class="row">
      <button id="cfStartBtn" type="button">Start Cloudflare Tunnel</button>
      <button id="cfStopBtn" type="button" class="danger">Stop Tunnel</button>
      <button id="cfRefreshBtn" type="button" class="secondary">Refresh Status</button>
    </div>
    <div class="urlbox">
      <code id="cfUrl">Start tunnel to generate a Gemini Web MCP HTTPS URL...</code>
      <button id="cfCopyBtn" type="button" class="secondary">Copy URL</button>
    </div>
    <pre id="cfLogs">Loading Cloudflare tunnel status...</pre>
  </div>
  <div class="card">
    <h2>Runtime Configuration</h2>
    <div class="kv">
      <div class="muted">Module ID</div><div><code>{MODULE_ID}</code></div>
      <div class="muted">Standalone Listen</div><div><code>http://{host}:{port}</code> (<code>--serve --cloudflare</code>)</div>
      <div class="muted">Gateway MCP Path</div><div><code>{prefix}/mcp/&lt;SECRET&gt;</code></div>
      <div class="muted">Secret Preview</div><div><code>{masked}</code></div>
      <div class="muted">Allowed Root</div><div><code>{allowed_root}</code></div>
      <div class="muted">Default Workdir</div><div><code>{default_workdir}</code></div>
      <div class="muted">agy Binary</div><div><code>{agy_bin}</code></div>
      <div class="muted">cloudflared Binary</div><div><code>{cf_bin}</code></div>
      <div class="muted">Timeouts</div><div><code>{default_timeout}s</code> default / <code>{max_timeout}s</code> max</div>
      <div class="muted">Skip Permissions</div><div><code>{allow_skip}</code></div>
    </div>
  </div>
  <div class="card">
    <h2>Live Diagnostics (<code>agy_server_status</code>)</h2>
    <div class="row">
      <input id="workdir" type="text" placeholder="Optional workdir inside allowed root (e.g. gateway-modules)" />
      <button id="checkBtn" type="button">Check VPS &amp; agy Status</button>
    </div>
    <pre id="out">Click "Check VPS &amp; agy Status" to run agy_server_status.</pre>
  </div>
</div>
<script>const prefix = {prefix_json};{DASHBOARD_SCRIPT}</script>
</body>
</html>"#,
        host = html_escape(&cfg.host),
        port = cfg.port,
        allowed_root = html_escape(&cfg.allowed_root.display().to_string()),
        default_workdir = html_escape(&cfg.default_workdir.display().to_string()),
        agy_bin = html_escape(&cfg.agy_bin),
        cf_bin = html_escape(&cfg.cloudflared_bin),
        cf_hostname = html_escape(cfg.cloudflare_public_hostname.as_deref().unwrap_or("")),
        default_timeout = cfg.default_timeout_sec,
        max_timeout = cfg.max_timeout_sec,
        allow_skip = cfg.allow_skip_permissions,
        prefix_json = serde_json::to_string(prefix).unwrap_or_else(|_| "\"\"".to_string()),
    )
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
