//! Embedded Zero-CDN Tabbed Dashboard UI for `gemini-web-module`.

use crate::domain::{
    mask_secret_preview, summarize_cookie_preview, truncate_chars, GeminiConfig, GeminiTask,
    TaskStatus, PHYSICAL_TABLE_TASK,
};

pub fn render_dashboard_html(mount: &str, cfg: &GeminiConfig, tasks: &[GeminiTask]) -> String {
    render_dashboard_html_with_tab(mount, cfg, tasks, "tasks")
}

pub fn render_dashboard_html_with_tab(
    mount: &str,
    cfg: &GeminiConfig,
    tasks: &[GeminiTask],
    active_tab: &str,
) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let cookie_badge = if cfg.cookie.trim().is_empty() {
        "<span id='badgeCookie' class='badge warn'>No Cookie</span>"
    } else {
        "<span id='badgeCookie' class='badge ok'>Cookie Set</span>"
    };
    let at_badge = if cfg.at_token.trim().is_empty() {
        "<span id='badgeAt' class='badge warn'>No XSRF (at)</span>"
    } else {
        "<span id='badgeAt' class='badge ok'>XSRF Ready</span>"
    };
    let api_badge = if cfg.api_key.trim().is_empty() {
        "<span id='badgeApi' class='badge'>No API Key</span>"
    } else {
        "<span id='badgeApi' class='badge ok'>API Key Ready</span>"
    };

    let rows = render_initial_task_rows(tasks);
    let safe_base_js = escape_js_string(mount);
    let safe_tab_js = escape_js_string(active_tab);
    let model_esc = escape_html(&cfg.default_model);
    let bl_esc = escape_html(&cfg.build_label);
    let (_, cookie_preview_raw) = summarize_cookie_preview(&cfg.cookie);
    let cookie_preview_esc = if cookie_preview_raw.is_empty() {
        "(not configured)".to_string()
    } else {
        escape_html(&cookie_preview_raw)
    };
    let at_preview_raw = mask_secret_preview(&cfg.at_token);
    let at_preview_esc = if at_preview_raw.is_empty() {
        "(not configured)".to_string()
    } else {
        escape_html(&at_preview_raw)
    };
    let api_preview_raw = mask_secret_preview(&cfg.api_key);
    let api_preview_esc = if api_preview_raw.is_empty() {
        "(not configured)".to_string()
    } else {
        escape_html(&api_preview_raw)
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Gemini Web Module v{version}</title>
<style>
:root{{--bg:#0f172a;--panel:#1e293b;--panel2:#0b1220;--border:#334155;--text:#e2e8f0;--muted:#94a3b8;--accent:#2563eb;--ok:#059669;--warn:#d97706;--err:#dc2626}}
*{{box-sizing:border-box}}
body{{font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);margin:0;padding:20px;line-height:1.45}}
.wrap{{max-width:1260px;margin:0 auto}}
.card{{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:16px}}
h1{{font-size:20px;margin:0 0 8px 0;display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
h2{{font-size:15px;margin:0 0 12px 0;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}}
.meta{{font-size:13px;color:var(--muted);margin:0}}
.tabs{{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap;border-bottom:1px solid var(--border);padding-bottom:10px}}
.tab-btn{{background:var(--panel);color:var(--muted);border:1px solid var(--border);border-radius:8px;padding:8px 14px;font-weight:600;cursor:pointer}}
.tab-btn.active{{background:var(--accent);color:#fff;border-color:var(--accent)}}
.tab-pane{{display:none}}
.tab-pane.active{{display:block}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;background:#334155;font-size:11px;font-weight:600;text-transform:uppercase}}
.badge.ok,.badge.completed{{background:#065f46;color:#a7f3d0}}
.badge.warn,.badge.pending{{background:#78350f;color:#fde68a}}
.badge.running{{background:#1e3a8a;color:#bfdbfe}}
.badge.err,.badge.failed{{background:#7f1d1d;color:#fecaca}}
.badge.cancelled{{background:#334155;color:#cbd5e1}}
.row{{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px}}
.row > input,.row > select{{flex:1;min-width:160px}}
input,textarea,select{{width:100%;background:var(--panel2);color:var(--text);border:1px solid #475569;border-radius:6px;padding:8px 10px;margin:4px 0;font-size:13px}}
textarea{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}
button{{background:var(--accent);color:#fff;border:none;border-radius:6px;padding:7px 12px;font-size:13px;font-weight:600;cursor:pointer}}
button.sec{{background:#334155;color:var(--text)}}
button.ok{{background:var(--ok)}}
button.danger{{background:var(--err)}}
button:disabled{{opacity:0.55;cursor:wait}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{border-bottom:1px solid var(--border);padding:8px 6px;text-align:left;vertical-align:top}}
th{{color:var(--muted);font-size:12px}}
code,pre{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}}
pre{{background:var(--panel2);border:1px solid var(--border);border-radius:6px;padding:10px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;max-height:280px;margin:6px 0}}
.toast{{position:fixed;bottom:18px;right:18px;background:#1e293b;border:1px solid var(--accent);padding:10px 14px;border-radius:8px;font-size:13px;display:none;z-index:99}}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>✨ Gemini Web Module <code>v{version}</code></h1>
    <p class="meta">SQLite Table: <code>{PHYSICAL_TABLE_TASK}</code> &bull; Model: <code id="hdrModel">{model_esc}</code> &bull; AuthUser: <code id="hdrAuth">{authuser}</code> &bull; {cookie_badge} {at_badge} {api_badge}</p>
  </div>

  <div class="tabs" role="tablist">
    <button class="tab-btn" id="tab-btn-tasks" onclick="switchTab('tasks')">📋 Tasks (<span id="tasksCount">{task_len}</span>)</button>
    <button class="tab-btn" id="tab-btn-session" onclick="switchTab('session')">🔑 Session &amp; HAR Import</button>
    <button class="tab-btn" id="tab-btn-conversations" onclick="switchTab('conversations')">💬 Conversations</button>
  </div>

  <div class="tab-pane" id="pane-tasks">
    <div class="card">
      <h2>Create / Run Gemini Task</h2>
      <div class="row">
        <input id="taskTitle" placeholder="Task title (optional, auto-derived from prompt)" />
        <input id="taskModel" value="{model_esc}" placeholder="Model (e.g. gemini-4-carbon)" />
        <select id="taskThreadMode" style="max-width:210px" title="Thread routing mode">
          <option value="auto">Thread: Auto (Continue / New)</option>
          <option value="new">Thread: New Thread</option>
          <option value="continue">Thread: Continue Old Only</option>
        </select>
        <input id="taskConvId" placeholder="Old Thread Conversation ID (optional, e.g. c_...)" />
        <input id="taskAuthuser" type="number" value="{authuser}" style="max-width:110px" title="Google authuser slot" />
      </div>
      <textarea id="taskPrompt" rows="3" placeholder="Prompt for Gemini Web..."></textarea>
      <div class="row">
        <button class="ok" id="btnCreateRun" onclick="createTask(true)">⚡ Create &amp; Run Now</button>
        <button id="btnCreateQueue" onclick="createTask(false)">+ Create Pending Task</button>
        <span id="taskStatusMsg" style="font-size:12px;color:var(--muted)"></span>
      </div>
    </div>

    <div class="card" id="taskDetailCard" style="display:none">
      <h2>Task Inspector &amp; Editor <button class="sec" onclick="closeInspector()">✕ Close</button></h2>
      <div class="row">
        <input id="editId" readonly style="max-width:290px;opacity:0.8" />
        <input id="editTitle" placeholder="Task title" />
        <select id="editStatus" style="max-width:160px">
          <option value="pending">pending</option>
          <option value="running">running</option>
          <option value="completed">completed</option>
          <option value="failed">failed</option>
          <option value="cancelled">cancelled</option>
        </select>
        <input id="editConvId" placeholder="Conversation ID" />
      </div>
      <textarea id="editPrompt" rows="3" placeholder="Task prompt"></textarea>
      <div class="row">
        <button onclick="saveTaskEdits()">💾 Save Changes</button>
        <button class="ok" onclick="runTask(document.getElementById('editId').value)">▶ Run Now</button>
        <button class="sec" onclick="continueFromTask()">↩ Continue in New Task</button>
      </div>
      <div style="font-size:12px;color:var(--muted);margin-top:6px">Result / Error Output:</div>
      <pre id="inspectorOutput">-</pre>
    </div>

    <div class="card">
      <h2>
        <span>Tasks Table (<code>{PHYSICAL_TABLE_TASK}</code>)</span>
        <span class="row" style="margin:0">
          <select id="statusFilter" onchange="refreshTasks()" style="width:auto;margin:0">
            <option value="">All Statuses</option>
            <option value="pending">pending</option>
            <option value="running">running</option>
            <option value="completed">completed</option>
            <option value="failed">failed</option>
            <option value="cancelled">cancelled</option>
          </select>
          <button class="sec" onclick="refreshTasks()">↻ Refresh</button>
        </span>
      </h2>
      <table>
        <thead><tr><th>ID</th><th>Title / Model</th><th>Status</th><th>Conversation</th><th>Result / Error</th><th>Actions</th></tr></thead>
        <tbody id="tasksTbody">{rows}</tbody>
      </table>
    </div>
  </div>

  <div class="tab-pane" id="pane-session">
    <div class="card">
      <h2>📦 Saved Session &amp; Data Overview
        <span class="row" style="margin:0">
          <button class="sec" onclick="syncConfigHeader()">↻ Refresh Saved Data</button>
          <button class="sec" onclick="switchTab('tasks')">📋 View Tasks</button>
          <button class="sec" onclick="switchTab('conversations');loadConversations()">💬 Load Conversations</button>
        </span>
      </h2>
      <table>
        <tbody>
          <tr><th style="width:180px">Saved Cookie</th><td><code id="savedCookiePreview">{cookie_preview_esc}</code></td></tr>
          <tr><th>XSRF Token (<code>at</code>)</th><td><code id="savedAtPreview">{at_preview_esc}</code></td></tr>
          <tr><th>API Key</th><td><code id="savedApiPreview">{api_preview_esc}</code></td></tr>
          <tr><th>AuthUser / Model</th><td>AuthUser: <code id="savedAuthuser">{authuser}</code> &bull; Model: <code id="savedModel">{model_esc}</code> &bull; Build: <code id="savedBl">{bl_esc}</code></td></tr>
          <tr><th>Saved Tasks in DB</th><td><code id="savedTaskCount">{task_len}</code> task(s) in <code>{PHYSICAL_TABLE_TASK}</code></td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>⚡ Quick 1-Step Setup (Paste Cookie, Copy as cURL, or Load ck-gemini.txt)</h2>
      <p class="meta">Paste a raw Cookie header, Chrome DevTools "Copy as cURL" from any <code>gemini.google.com</code> request, or select <code>ck-gemini.txt</code> / Netscape <code>cookies.txt</code>. Tokens (<code>SNlM0e</code>, <code>bl</code>, <code>d2zJAe</code>) and login state are refreshed automatically.</p>
      <div class="row">
        <input type="file" id="quickSessionFile" accept=".txt,.cookie,.curl,text/plain" onchange="loadQuickSessionFile(this)" />
      </div>
      <textarea id="quickSessionInput" rows="4" placeholder="Paste Cookie (__Secure-1PSID=...; SAPISID=...) OR curl 'https://gemini.google.com/...' -H 'cookie: ...'"></textarea>
      <div class="row">
        <button class="ok" id="btnBootstrap" onclick="bootstrapSession(false)">⚡ Save &amp; Auto-Verify Session</button>
        <button class="sec" id="btnTestSession" onclick="bootstrapSession(true)">🔍 Test &amp; Refresh Current Session</button>
      </div>
      <pre id="bootstrapOut">(Paste Cookie or Copy as cURL above, select ck-gemini.txt, or click "Test &amp; Refresh Current Session")</pre>
    </div>

    <div class="card">
      <h2>Import HAR Capture (Browser Upload or Server Path)</h2>
      <div class="row">
        <input type="file" id="harFile" accept=".har,.json,application/json" />
        <button class="ok" onclick="uploadHarFile()">📤 Upload .har File &amp; Seed Tasks</button>
      </div>
      <div class="row">
        <input id="harPath" placeholder="Or server-side path to gemini.google.com.har" />
        <button class="sec" onclick="importHar()">Import Server HAR Path</button>
      </div>
      <pre id="harOut">(Upload or import a Gemini Web .har capture to extract cookies, XSRF token, API key, and seed tasks)</pre>
    </div>

    <div class="card">
      <h2>Direct Session Configuration</h2>
      <div class="row">
        <input id="cfgAuthuser" type="number" value="{authuser}" placeholder="AuthUser (e.g. 2)" />
        <input id="cfgModel" value="{model_esc}" placeholder="Default Model" />
        <input id="cfgBuildLabel" value="{bl_esc}" placeholder="Build Label (bl)" />
        <input id="cfgTimeout" type="number" value="{timeout}" placeholder="Timeout (s)" style="max-width:130px" />
      </div>
      <input id="cfgCookie" type="password" placeholder="Session Cookie (__Secure-1PSID=...; SAPISID=...) — leave blank to keep current" />
      <div class="row">
        <input id="cfgAtToken" type="password" placeholder="XSRF Token (at) — leave blank to keep current" />
        <input id="cfgApiKey" type="password" placeholder="X-Goog-Api-Key — leave blank to keep current" />
        <button id="btnSaveCfg" onclick="saveSessionConfig()">💾 Save Session Config</button>
      </div>
      <pre id="cfgOut" style="display:none"></pre>
    </div>
  </div>

  <div class="tab-pane" id="pane-conversations">
    <div class="card">
      <h2>Recent Gemini Web Conversations (<code>MaZiqc</code> / <code>hNvQHb</code>)
        <button class="sec" onclick="loadConversations()">↻ Fetch Conversations</button>
      </h2>
      <table>
        <thead><tr><th>Conversation ID</th><th>Title</th><th>Actions</th></tr></thead>
        <tbody id="convTbody"><tr><td colspan="3">Click "Fetch Conversations" to query live Gemini Web history.</td></tr></tbody>
      </table>
      <pre id="convTurnsOut" style="display:none"></pre>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>{JS_LOGIC}</script>
</body>
</html>"#,
        authuser = cfg.authuser,
        timeout = cfg.timeout_secs,
        task_len = tasks.len(),
        JS_LOGIC = build_dashboard_js(&safe_base_js, &safe_tab_js),
    )
}

fn render_initial_task_rows(tasks: &[GeminiTask]) -> String {
    if tasks.is_empty() {
        return "<tr><td colspan='6'>No tasks in table yet.</td></tr>".to_string();
    }
    let mut rows = String::with_capacity(tasks.len() * 320);
    for t in tasks {
        let preview = select_task_preview(t);
        let id_esc = escape_html(&t.id);
        let st = escape_html(t.status.as_str());
        rows.push_str(&format!(
            "<tr>
                <td><code>{id_esc}</code></td>
                <td><b>{}</b><br><small><code>{}</code></small></td>
                <td><span class='badge {st}'>{st}</span></td>
                <td><code>{}</code></td>
                <td>{}</td>
                <td>
                  <button data-id=\"{id_esc}\" onclick=\"runTask(this.dataset.id)\">Run</button>
                  <button class=\"sec\" data-id=\"{id_esc}\" onclick=\"inspectTask(this.dataset.id)\">View</button>
                  <button class=\"danger\" data-id=\"{id_esc}\" onclick=\"delTask(this.dataset.id)\">Delete</button>
                </td>
            </tr>",
            escape_html(&t.title),
            escape_html(&t.model),
            escape_html(t.conversation_id.as_deref().unwrap_or("-")),
            escape_html(&truncate_chars(preview, 90)),
        ));
    }
    rows
}

fn build_dashboard_js(safe_base_js: &str, safe_tab_js: &str) -> String {
    format!(
        r#"const SERVER_MOUNT = {safe_base_js};
const INITIAL_TAB = {safe_tab_js};
const BASE = (() => {{
  const p = (window.location.pathname || '').replace(/\/+$/, '');
  for (const sfx of ['/tasks/ui', '/v1/config-page', '/config-page', '/settings', '/config', '/ui']) {{
    if (p.endsWith(sfx)) return p.slice(0, -sfx.length);
  }}
  if (p.startsWith('/custom/') || p.startsWith('/modules/')) return p;
  return SERVER_MOUNT || '';
}})();

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));

function toast(msg) {{
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(() => {{ el.style.display = 'none'; }}, 3400);
}}

function showErr(msg) {{
  const out = document.getElementById('harOut');
  if (out) out.textContent = msg;
  const st = document.getElementById('taskStatusMsg');
  if (st) st.textContent = msg;
  toast(msg);
}}

function switchTab(name) {{
  for (const t of ['tasks', 'session', 'conversations']) {{
    const btn = document.getElementById('tab-btn-' + t);
    const pane = document.getElementById('pane-' + t);
    if (btn) btn.classList.toggle('active', t === name);
    if (pane) pane.classList.toggle('active', t === name);
  }}
}}

async function apiJson(path, opts) {{
  const r = await fetch(BASE + path, opts);
  const txt = await r.text();
  let data = {{}};
  try {{ data = txt ? JSON.parse(txt) : {{}}; }} catch (_) {{ data = {{ error: txt }}; }}
  if (!r.ok) {{
    const errMsg = (typeof data.error === 'string' ? data.error : (data.error && data.error.message)) || data.message || txt || ('HTTP ' + r.status);
    throw new Error(errMsg);
  }}
  return data;
}}

function setBadge(id, ok, okText, warnText, warnCls) {{
  const el = document.getElementById(id);
  if (!el) return;
  el.className = 'badge ' + (ok ? 'ok' : (warnCls || 'warn'));
  el.textContent = ok ? okText : warnText;
}}

async function syncConfigHeader(cfgOverride) {{
  try {{
    const cfg = cfgOverride || await apiJson('/config');
    const hdrModel = document.getElementById('hdrModel');
    const hdrAuth = document.getElementById('hdrAuth');
    if (hdrModel && cfg.default_model) hdrModel.textContent = cfg.default_model;
    if (hdrAuth && cfg.authuser !== undefined) hdrAuth.textContent = String(cfg.authuser);
    setBadge('badgeCookie', !!cfg.cookie_configured, 'Cookie Set', 'No Cookie', 'warn');
    setBadge('badgeAt', !!cfg.at_token_configured, 'XSRF Ready', 'No XSRF (at)', 'warn');
    setBadge('badgeApi', !!cfg.api_key_configured, 'API Key Ready', 'No API Key', '');
    if (cfg.authuser !== undefined) {{
      const ca = document.getElementById('cfgAuthuser');
      const ta = document.getElementById('taskAuthuser');
      if (ca) ca.value = String(cfg.authuser);
      if (ta) ta.value = String(cfg.authuser);
    }}
    if (cfg.default_model) {{
      const cm = document.getElementById('cfgModel');
      const tm = document.getElementById('taskModel');
      if (cm) cm.value = cfg.default_model;
      if (tm) tm.value = cfg.default_model;
    }}
    if (cfg.build_label) {{
      const cb = document.getElementById('cfgBuildLabel');
      if (cb) cb.value = cfg.build_label;
    }}
    if (cfg.timeout_secs) {{
      const ct = document.getElementById('cfgTimeout');
      if (ct) ct.value = String(cfg.timeout_secs);
    }}
    const setText = (id, val) => {{ const el = document.getElementById(id); if (el) el.textContent = val; }};
    setText('savedCookiePreview', cfg.cookie_preview || '(not configured)');
    setText('savedAtPreview', cfg.at_token_preview || '(not configured)');
    setText('savedApiPreview', cfg.api_key_preview || '(not configured)');
    if (cfg.authuser !== undefined) setText('savedAuthuser', String(cfg.authuser));
    if (cfg.default_model) setText('savedModel', cfg.default_model);
    if (cfg.build_label) setText('savedBl', cfg.build_label);
    if (cfg.task_count !== undefined) setText('savedTaskCount', String(cfg.task_count));
  }} catch (_) {{}}
}}

async function loadQuickSessionFile(fileInput) {{
  if (!fileInput || !fileInput.files || !fileInput.files.length) return;
  try {{
    const text = (await fileInput.files[0].text()).replace(/^\uFEFF/, '').trim();
    document.getElementById('quickSessionInput').value = text;
    document.getElementById('bootstrapOut').textContent = 'Loaded ' + fileInput.files[0].name + ' (' + text.length + ' chars). Click "Save & Auto-Verify Session" to apply.';
    toast('Loaded ' + fileInput.files[0].name);
  }} catch (e) {{
    showErr('Failed reading file: ' + e.message);
  }} finally {{
    fileInput.value = '';
  }}
}}

async function refreshTasks() {{
  try {{
    const st = document.getElementById('statusFilter').value;
    const qs = st ? ('?limit=50&status=' + encodeURIComponent(st)) : '?limit=50';
    const data = await apiJson('/tasks' + qs);
    const list = data.tasks || [];
    document.getElementById('tasksCount').textContent = String(list.length);
    const tbody = document.getElementById('tasksTbody');
    if (!list.length) {{
      tbody.innerHTML = "<tr><td colspan='6'>No tasks matching filter.</td></tr>";
      return;
    }}
    tbody.innerHTML = list.map(t => {{
      const prev = (t.status === 'failed' ? (t.error_message || t.result_text) : (t.result_text || t.error_message)) || '-';
      const shortPrev = prev.length > 90 ? prev.slice(0, 90) + '...' : prev;
      const canCancel = t.status === 'pending' || t.status === 'running';
      return `<tr>
        <td><code>${{esc(t.id)}}</code></td>
        <td><b>${{esc(t.title)}}</b><br><small><code>${{esc(t.model)}}</code></small></td>
        <td><span class="badge ${{esc(t.status)}}">${{esc(t.status)}}</span></td>
        <td><code>${{esc(t.conversation_id || '-')}}</code></td>
        <td>${{esc(shortPrev)}}</td>
        <td>
          <button data-id="${{esc(t.id)}}" onclick="runTask(this.dataset.id)">Run</button>
          <button class="sec" data-id="${{esc(t.id)}}" onclick="inspectTask(this.dataset.id)">View</button>
          ${{canCancel ? `<button class="sec" data-id="${{esc(t.id)}}" onclick="cancelTask(this.dataset.id)">Cancel</button>` : ''}}
          <button class="danger" data-id="${{esc(t.id)}}" onclick="delTask(this.dataset.id)">Delete</button>
        </td>
      </tr>`;
    }}).join('');
  }} catch (e) {{ showErr('Refresh failed: ' + e.message); }}
}}

async function createTask(runImmediately) {{
  const title = document.getElementById('taskTitle').value.trim();
  const prompt = document.getElementById('taskPrompt').value.trim();
  const model = document.getElementById('taskModel').value.trim();
  const conversation_id = document.getElementById('taskConvId').value.trim();
  const authuser = Number(document.getElementById('taskAuthuser').value || 2);
  if (!prompt) {{ showErr('Prompt cannot be empty'); return; }}
  const btn = document.getElementById(runImmediately ? 'btnCreateRun' : 'btnCreateQueue');
  try {{
    btn.disabled = true;
    document.getElementById('taskStatusMsg').textContent = runImmediately ? 'Dispatching to Gemini Web...' : 'Creating task...';
    const thread_mode = (document.getElementById('taskThreadMode') && document.getElementById('taskThreadMode').value) || 'auto';
    const payload = {{ prompt, authuser, thread_mode, run_immediately: !!runImmediately }};
    if (title) payload.title = title;
    if (model) payload.model = model;
    if (conversation_id && thread_mode !== 'new') payload.conversation_id = conversation_id;
    const task = await apiJson('/tasks/create', {{
      method: 'POST', headers: {{ 'content-type': 'application/json' }}, body: JSON.stringify(payload)
    }});
    document.getElementById('taskPrompt').value = '';
    document.getElementById('taskTitle').value = '';
    document.getElementById('taskStatusMsg').textContent = `Task ${{task.id}} -> ${{task.status}}`;
    toast(`Task ${{task.id}} (${{task.status}})`);
    await refreshTasks();
    if (runImmediately) await inspectTask(task.id);
  }} catch (e) {{ showErr(e.message); }} finally {{ btn.disabled = false; }}
}}

async function runTask(id) {{
  if (!id) return;
  try {{
    toast('Running ' + id + '...');
    const task = await apiJson('/tasks/run', {{
      method: 'POST', headers: {{ 'content-type': 'application/json' }}, body: JSON.stringify({{ id }})
    }});
    toast(`Task ${{task.id}}: ${{task.status}}`);
    await refreshTasks();
    await inspectTask(id);
  }} catch (e) {{ showErr(e.message); }}
}}

async function cancelTask(id) {{
  try {{
    await apiJson('/tasks/cancel', {{
      method: 'POST', headers: {{ 'content-type': 'application/json' }}, body: JSON.stringify({{ id }})
    }});
    toast('Cancelled ' + id);
    await refreshTasks();
  }} catch (e) {{ showErr(e.message); }}
}}

async function delTask(id) {{
  try {{
    await apiJson('/tasks/delete', {{
      method: 'POST', headers: {{ 'content-type': 'application/json' }}, body: JSON.stringify({{ id }})
    }});
    if (document.getElementById('editId').value === id) closeInspector();
    toast('Deleted ' + id);
    await refreshTasks();
  }} catch (e) {{ showErr(e.message); }}
}}

async function inspectTask(id) {{
  try {{
    const t = await apiJson('/tasks/get?id=' + encodeURIComponent(id));
    document.getElementById('editId').value = t.id;
    document.getElementById('editTitle').value = t.title || '';
    document.getElementById('editStatus').value = t.status || 'pending';
    document.getElementById('editConvId').value = t.conversation_id || '';
    document.getElementById('editPrompt').value = t.prompt || '';
    const out = t.error_message ? (`ERROR: ${{t.error_message}}\n\n${{t.result_text || ''}}`).trim() : (t.result_text || '(No output yet)');
    document.getElementById('inspectorOutput').textContent = out;
    document.getElementById('taskDetailCard').style.display = 'block';
  }} catch (e) {{ showErr(e.message); }}
}}

function closeInspector() {{
  document.getElementById('taskDetailCard').style.display = 'none';
}}

function continueFromTask() {{
  const cid = document.getElementById('editConvId').value.trim();
  if (cid) {{
    document.getElementById('taskConvId').value = cid;
    document.getElementById('taskPrompt').focus();
    toast('Bound continuation to ' + cid);
  }} else {{
    toast('This task has no conversation_id yet');
  }}
}}

async function saveTaskEdits() {{
  const id = document.getElementById('editId').value;
  try {{
    await apiJson('/tasks/update', {{
      method: 'POST',
      headers: {{ 'content-type': 'application/json' }},
      body: JSON.stringify({{
        id,
        title: document.getElementById('editTitle').value.trim(),
        status: document.getElementById('editStatus').value,
        conversation_id: document.getElementById('editConvId').value.trim(),
        prompt: document.getElementById('editPrompt').value.trim()
      }})
    }});
    toast('Updated ' + id);
    await refreshTasks();
    await inspectTask(id);
  }} catch (e) {{ showErr(e.message); }}
}}

async function bootstrapSession(testExistingOnly) {{
  const input = testExistingOnly ? '' : document.getElementById('quickSessionInput').value.trim();
  if (!testExistingOnly && !input) {{ showErr('Paste a Cookie header, Copy as cURL, or cookies.txt first'); return; }}
  const btn = document.getElementById(testExistingOnly ? 'btnTestSession' : 'btnBootstrap');
  try {{
    btn.disabled = true;
    document.getElementById('bootstrapOut').textContent = 'Verifying session with gemini.google.com/app...';
    const payload = {{ verify_live: true }};
    if (input) payload.input = input;
    const res = await apiJson('/session/bootstrap', {{
      method: 'POST', headers: {{ 'content-type': 'application/json' }}, body: JSON.stringify(payload)
    }});
    document.getElementById('bootstrapOut').textContent = JSON.stringify(res, null, 2);
    if (!testExistingOnly) document.getElementById('quickSessionInput').value = '';
    await syncConfigHeader();
    toast(res.authenticated ? ('Session OK: ' + (res.email || 'authenticated')) : 'Session saved (not authenticated)');
  }} catch (e) {{
    document.getElementById('bootstrapOut').textContent = 'Bootstrap error: ' + e.message;
    showErr(e.message);
  }} finally {{ btn.disabled = false; }}
}}

async function importHar() {{
  const har_path = document.getElementById('harPath').value.trim();
  if (!har_path) {{ showErr('Enter a server HAR path or select a local .har file above'); return; }}
  try {{
    const summary = await apiJson('/har/import', {{
      method: 'POST', headers: {{ 'content-type': 'application/json' }}, body: JSON.stringify({{ har_path, seed_tasks: true }})
    }});
    document.getElementById('harOut').textContent = JSON.stringify(summary, null, 2);
    toast(`Imported HAR: seeded ${{(summary.seeded_task_ids || []).length}} task(s)`);
    await syncConfigHeader();
    await refreshTasks();
  }} catch (e) {{ showErr(e.message); }}
}}

async function uploadHarFile() {{
  const input = document.getElementById('harFile');
  if (!input.files || !input.files.length) {{ showErr('Select a .har or .json file first'); return; }}
  try {{
    document.getElementById('harOut').textContent = 'Parsing & compacting HAR file...';
    const raw = (await input.files[0].text()).replace(/^\uFEFF/, '');
    const parsed = JSON.parse(raw);
    const entries = (parsed.log && Array.isArray(parsed.log.entries)) ? parsed.log.entries : [];
    const keepHeaders = new Set(['cookie', 'x-goog-authuser', 'x-goog-api-key']);
    const slimEntries = [];
    for (const e of entries) {{
      const req = (e && e.request) || {{}};
      const u = req.url || '';
      if (!u.includes('gemini.google.com') && !u.includes('.clients6.google.com')) continue;
      const resContent = (e && e.response && e.response.content) || {{}};
      const resText = typeof resContent.text === 'string' ? resContent.text : '';
      const keepResp = u.includes('rpcids=hNvQHb') || u.includes('rpcids=mXV10b') || (u.includes('gemini.google.com') && resText.includes('WIZ_global_data'));
      const item = {{
        request: {{
          url: u,
          headers: (Array.isArray(req.headers) ? req.headers : []).filter(h => h && h.name && keepHeaders.has(String(h.name).toLowerCase())),
          cookies: Array.isArray(req.cookies) ? req.cookies : []
        }}
      }};
      if (req.postData && typeof req.postData.text === 'string') {{
        item.request.postData = {{ text: req.postData.text }};
      }}
      if (keepResp) {{
        item.response = {{ content: {{ text: resText, encoding: resContent.encoding || '' }} }};
      }}
      slimEntries.push(item);
    }}
    const summary = await apiJson('/har/import', {{
      method: 'POST', headers: {{ 'content-type': 'application/json' }}, body: JSON.stringify({{ log: {{ entries: slimEntries }}, seed_tasks: true }})
    }});
    document.getElementById('harOut').textContent = JSON.stringify(summary, null, 2);
    toast(`Uploaded HAR: authuser=${{summary.authuser ?? '-'}}, seeded ${{(summary.seeded_task_ids || []).length}} task(s)`);
    await syncConfigHeader();
    await refreshTasks();
  }} catch (e) {{
    showErr('HAR upload error: ' + e.message);
  }} finally {{
    input.value = '';
  }}
}}

async function saveSessionConfig() {{
  const btn = document.getElementById('btnSaveCfg');
  const out = document.getElementById('cfgOut');
  try {{
    if (btn) btn.disabled = true;
    const rawAuth = document.getElementById('cfgAuthuser').value.trim();
    const authuser = rawAuth === '' ? 0 : Number(rawAuth);
    const payload = {{
      authuser: Number.isFinite(authuser) ? authuser : 0,
      default_model: document.getElementById('cfgModel').value.trim(),
      build_label: document.getElementById('cfgBuildLabel').value.trim(),
      timeout_secs: Number(document.getElementById('cfgTimeout').value || 30)
    }};
    const cleanOneLine = s => s.replace(/[\r\n\0]+/g, ' ').trim();
    const cookie = cleanOneLine(document.getElementById('cfgCookie').value);
    const at_token = cleanOneLine(document.getElementById('cfgAtToken').value);
    const api_key = cleanOneLine(document.getElementById('cfgApiKey').value);
    if (cookie) payload.cookie = cookie;
    if (at_token) payload.at_token = at_token;
    if (api_key) payload.api_key = api_key;
    const saved = await apiJson('/config', {{
      method: 'POST', headers: {{ 'content-type': 'application/json' }}, body: JSON.stringify(payload)
    }});
    document.getElementById('cfgCookie').value = '';
    document.getElementById('cfgAtToken').value = '';
    document.getElementById('cfgApiKey').value = '';
    if (out) {{
      out.style.display = 'block';
      out.textContent = JSON.stringify(saved, null, 2);
    }}
    await syncConfigHeader(saved);
    toast('Session configuration saved');
  }} catch (e) {{
    if (out) {{
      out.style.display = 'block';
      out.textContent = 'Save error: ' + e.message;
    }}
    showErr(e.message);
  }} finally {{
    if (btn) btn.disabled = false;
  }}
}}

async function loadConversations() {{
  try {{
    const data = await apiJson('/conversations?limit=25');
    const items = data.conversations || [];
    const tbody = document.getElementById('convTbody');
    if (!items.length) {{
      tbody.innerHTML = "<tr><td colspan='3'>No conversations returned.</td></tr>";
      return;
    }}
    tbody.innerHTML = items.map(c => `<tr>
      <td><code>${{esc(c.conversation_id)}}</code></td>
      <td>${{esc(c.title)}}</td>
      <td>
        <button class="sec" data-cid="${{esc(c.conversation_id)}}" onclick="viewTurns(this.dataset.cid)">Turns</button>
        <button data-cid="${{esc(c.conversation_id)}}" onclick="useConvForTask(this.dataset.cid)">Continue in Task</button>
      </td>
    </tr>`).join('');
  }} catch (e) {{ showErr(e.message); }}
}}

async function viewTurns(cid) {{
  try {{
    const data = await apiJson('/conversations/get?conversation_id=' + encodeURIComponent(cid) + '&limit=10');
    const box = document.getElementById('convTurnsOut');
    box.style.display = 'block';
    box.textContent = JSON.stringify(data.turns || [], null, 2);
  }} catch (e) {{ showErr(e.message); }}
}}

function useConvForTask(cid) {{
  document.getElementById('taskConvId').value = cid;
  switchTab('tasks');
  document.getElementById('taskPrompt').focus();
  toast('Continuing conversation ' + cid);
}}

switchTab(INITIAL_TAB || 'tasks');
"#
    )
}

fn select_task_preview(t: &GeminiTask) -> &str {
    let non_empty_res = t.result_text.as_deref().filter(|s| !s.is_empty());
    let non_empty_err = t.error_message.as_deref().filter(|s| !s.is_empty());
    if t.status == TaskStatus::Failed {
        non_empty_err.or(non_empty_res).unwrap_or("-")
    } else {
        non_empty_res.or(non_empty_err).unwrap_or("-")
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn escape_js_string(s: &str) -> String {
    let encoded = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    encoded
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}
