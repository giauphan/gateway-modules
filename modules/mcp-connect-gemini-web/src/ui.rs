//! Interface Adapter: Self-contained zero-CDN HTML Dashboard for `/custom/mcp-connect-gemini-web/ui`.

use crate::domain::{mask_secret_preview, BridgeConfig, MODULE_ID, SERVICE_NAME};

/// Renders the embedded dashboard HTML showing bridge status, Gemini Web `DevMode` setup,
/// and interactive `agy_server_status` / `agy_ask_readonly` diagnostics.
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
<style>
  :root {{ --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --ok:#3fb950; --warn:#d29922; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:24px; }}
  .wrap {{ max-width:960px; margin:0 auto; display:grid; gap:16px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px 20px; }}
  h1 {{ margin:0 0 6px; font-size:1.35rem; }}
  h2 {{ margin:0 0 10px; font-size:1.05rem; color:var(--accent); }}
  .muted {{ color:var(--muted); font-size:0.9rem; }}
  .kv {{ display:grid; grid-template-columns:200px 1fr; gap:8px 12px; font-size:0.92rem; }}
  code, pre {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; background:#0b0f14; border:1px solid var(--border); border-radius:6px; }}
  code {{ padding:2px 6px; font-size:0.86rem; }}
  pre {{ padding:12px; overflow:auto; margin:8px 0 0; font-size:0.84rem; white-space:pre-wrap; }}
  .row {{ display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-top:10px; }}
  input {{ background:#0b0f14; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 10px; flex:1; min-width:220px; }}
  button {{ background:var(--accent); color:#0d1117; border:none; border-radius:6px; padding:8px 14px; font-weight:600; cursor:pointer; }}
  button:hover {{ opacity:0.9; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.78rem; background:rgba(63,185,80,0.16); color:var(--ok); border:1px solid rgba(63,185,80,0.4); }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>🔌 MCP Connect Gemini Web <span class="badge">Rust Native v{version}</span></h1>
    <div class="muted">MCP Streamable HTTP (2025-03-26 → 2025-11-25) bridge wrapping Antigravity CLI (<code>agy -p</code>) for Google Gemini Web Connected Apps.</div>
  </div>

  <div class="card">
    <h2>Runtime Configuration</h2>
    <div class="kv">
      <div class="muted">Module ID</div><div><code>{MODULE_ID}</code></div>
      <div class="muted">Standalone Listen</div><div><code>http://{host}:{port}</code> (via <code>--serve</code>)</div>
      <div class="muted">Gateway MCP Path</div><div><code>{prefix}/mcp/&lt;SECRET&gt;</code></div>
      <div class="muted">Secret Preview</div><div><code>{masked}</code></div>
      <div class="muted">Allowed Root</div><div><code>{allowed_root}</code></div>
      <div class="muted">Default Workdir</div><div><code>{default_workdir}</code></div>
      <div class="muted">agy Binary</div><div><code>{agy_bin}</code></div>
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

  <div class="card">
    <h2>Gemini Web Connected Apps Setup</h2>
    <div class="muted">1. Expose <code>127.0.0.1:{port}</code> (standalone <code>--serve</code>) or Toolcase Gateway over HTTPS (Cloudflare Tunnel / Nginx / Caddy, read timeout ≥ 300s).</div>
    <div class="muted">2. Open <code>https://gemini.google.com/devmode</code> → Connected Apps → Add a custom app.</div>
    <div class="muted">3. Paste <code>https://&lt;your-https-domain&gt;/mcp/&lt;SECRET_KEY&gt;</code> (or <code>{prefix}/mcp/&lt;SECRET_KEY&gt;</code> via Gateway).</div>
  </div>
</div>
<script>
const prefix = {prefix_json};
document.getElementById('checkBtn').addEventListener('click', async () => {{
  const out = document.getElementById('out');
  const workdir = document.getElementById('workdir').value.trim();
  out.textContent = 'Running agy_server_status...';
  try {{
    const args = workdir ? {{ workdir }} : {{}};
    const res = await fetch(prefix + '/tools/call', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ name: 'agy_server_status', arguments: args }})
    }});
    const data = await res.json();
    const text = data && data.content && data.content[0] && data.content[0].text;
    out.textContent = text || JSON.stringify(data, null, 2);
  }} catch (err) {{
    out.textContent = 'Error: ' + err;
  }}
}});
</script>
</body>
</html>"#,
        host = html_escape(&cfg.host),
        port = cfg.port,
        allowed_root = html_escape(&cfg.allowed_root.display().to_string()),
        default_workdir = html_escape(&cfg.default_workdir.display().to_string()),
        agy_bin = html_escape(&cfg.agy_bin),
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
