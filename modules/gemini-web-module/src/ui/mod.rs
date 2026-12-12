//! Embedded Zero-CDN Tabbed Dashboard UI for `gemini-web-module`.

mod script;

use crate::domain::{
    mask_secret_preview, summarize_cookie_preview, truncate_chars, GeminiConfig, GeminiTask,
    TaskStatus, PHYSICAL_TABLE_TASK,
};
use script::build_dashboard_js;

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
