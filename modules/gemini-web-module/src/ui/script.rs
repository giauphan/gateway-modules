//! Dashboard Client-Side JavaScript Template.

pub(super) fn build_dashboard_js(safe_base_js: &str, safe_tab_js: &str) -> String {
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
