"""
Embedded CSS and client-side JS assets for the Meta Business Suite Web UI.
Clean Architecture Layer: Presentation Layer.
"""

UI_CSS = """
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #0b0f17;
    --surface: #131924;
    --surface-2: #1b2232;
    --border: #273145;
    --text: #e2e8f0;
    --muted: #8b9bb4;
    --title: #f8fafc;
    --primary: #0866ff;
    --primary-hover: #1d75ff;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
    --cyan: #38bdf8;
  }
  body {
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: var(--bg);
    color: var(--text);
    padding: 0 20px 56px;
    line-height: 1.5;
  }
  .topbar {
    position: sticky;
    top: 0;
    z-index: 40;
    background: rgba(11, 15, 23, 0.92);
    backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
    margin: 0 -20px 24px;
    padding: 12px 20px;
  }
  .topbar-inner {
    max-width: 1120px;
    margin: 0 auto;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }
  .brand { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .brand h1 { font-size: 1.18rem; color: var(--title); display: flex; align-items: center; gap: 8px; }
  .nav-links { display: flex; gap: 6px; flex-wrap: wrap; }
  .nav-link {
    padding: 6px 11px;
    border-radius: 7px;
    background: transparent;
    border: 1px solid transparent;
    color: var(--muted);
    text-decoration: none;
    font-size: 0.84rem;
    font-weight: 600;
  }
  .nav-link:hover { background: var(--surface-2); border-color: var(--border); color: var(--title); }
  .container { max-width: 1120px; margin: 0 auto; }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .kpi-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 600; }
  .kpi-val { font-size: 1.15rem; font-weight: 700; color: var(--title); margin-top: 5px; word-break: break-all; }
  .kpi-sub { font-size: 0.76rem; color: var(--muted); margin-top: 3px; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 18px;
  }
  .card-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 14px;
    gap: 10px;
    flex-wrap: wrap;
  }
  h2 { font-size: 1.05rem; color: var(--title); }
  .badge { padding: 3px 10px; border-radius: 999px; font-size: 0.74rem; font-weight: 600; }
  .badge-ok { background: rgba(34, 197, 94, 0.15); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.35); }
  .badge-warn { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }
  .badge-info { background: rgba(56, 189, 248, 0.14); color: var(--cyan); border: 1px solid rgba(56, 189, 248, 0.35); }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  @media (max-width: 680px) { .grid-2 { grid-template-columns: 1fr; } }
  .field { margin-bottom: 12px; }
  label { display: block; font-size: 0.82rem; font-weight: 600; color: #cbd5e1; margin-bottom: 5px; }
  input, select, textarea {
    width: 100%;
    padding: 9px 11px;
    border-radius: 8px;
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--title);
    font-size: 0.88rem;
  }
  input:focus, select:focus, textarea:focus {
    outline: 2px solid rgba(8, 102, 255, 0.45);
    border-color: var(--primary);
  }
  .hint { font-size: 0.76rem; color: var(--muted); margin-top: 4px; }
  .row-flex { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .btn {
    padding: 8px 15px;
    border-radius: 8px;
    border: none;
    background: var(--primary);
    color: #fff;
    font-weight: 600;
    cursor: pointer;
    font-size: 0.86rem;
    transition: background 0.15s;
  }
  .btn:hover { background: var(--primary-hover); }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-secondary { background: var(--surface-2); border: 1px solid var(--border); color: var(--text); }
  .btn-secondary:hover { background: #263046; }
  .btn-danger { background: transparent; border: 1px solid var(--err); color: #fca5a5; }
  .btn-danger:hover { background: rgba(239, 68, 68, 0.18); }
  .btn-sm { padding: 5px 10px; font-size: 0.78rem; }
  .tab-bar { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  .tab-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }
  .lang-grid { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .lang-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 9px;
    border-radius: 999px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-size: 0.76rem;
    cursor: pointer;
  }
  .lang-chip input { width: auto; }
  .msg { margin-top: 12px; padding: 10px 14px; border-radius: 8px; font-size: 0.85rem; display: none; }
  .msg-ok { display: block; background: rgba(34, 197, 94, 0.14); border: 1px solid rgba(34, 197, 94, 0.35); color: #6ee7b7; }
  .msg-err { display: block; background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35); color: #fca5a5; }
  code { background: var(--bg); padding: 2px 6px; border-radius: 4px; color: var(--cyan); font-size: 0.82rem; }
  .dropzone { border: 2px dashed var(--border); border-radius: 10px; padding: 24px; text-align: center; cursor: pointer; transition: border-color 0.15s, background 0.15s; }
  .dropzone:hover, .dropzone.drag { border-color: var(--primary); background: rgba(8, 102, 255, 0.06); }
  .scope-card { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  pre.out-box { background: var(--bg); border: 1px solid var(--border); padding: 12px; border-radius: 8px; font-family: monospace; font-size: 0.82rem; color: var(--muted); white-space: pre-wrap; word-break: break-word; max-height: 260px; overflow-y: auto; }
  #toast {
    position: fixed; right: 20px; bottom: 20px; z-index: 80;
    min-width: 240px; max-width: 420px; padding: 10px 14px; border-radius: 8px;
    background: var(--surface-2); border: 1px solid var(--border); color: var(--title);
    font-size: 0.85rem; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.45); display: none;
  }
  #toast.show { display: block; }
  #toast.ok { border-color: var(--ok); }
  #toast.err { border-color: var(--err); color: #fca5a5; }
"""

UI_JS = """
  function showToast(msg, isError) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.className = 'show ' + (isError ? 'err' : 'ok');
    clearTimeout(window.__fbToastTimer);
    window.__fbToastTimer = setTimeout(() => { el.className = ''; }, 3400);
  }

  function parseScheduleInput(rawVal) {
    if (!rawVal || !String(rawVal).trim()) return { ok: true, value: undefined };
    const tsMs = new Date(rawVal).getTime();
    if (!Number.isFinite(tsMs)) return { ok: false, error: 'Invalid schedule date/time' };
    const tsSec = Math.floor(tsMs / 1000);
    if (tsSec <= Math.floor(Date.now() / 1000)) return { ok: false, error: 'Schedule time must be in the future' };
    return { ok: true, value: tsSec };
  }

  function switchStudioTab(tabId, btn) {
    document.querySelectorAll('.studio-tab').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.studio-panel').forEach((p) => p.classList.remove('active'));
    if (btn) btn.classList.add('active');
    const panel = document.getElementById('tab-' + tabId);
    if (panel) panel.classList.add('active');
  }

  async function handleHarFile(file) {
    if (!file) return;
    const statusEl = document.getElementById('har-status');
    statusEl.className = 'msg';
    statusEl.textContent = 'Parsing ' + file.name + '...';
    statusEl.style.display = 'block';

    try {
      const text = await file.text();
      const res = await fetch(NS + '/v1/config/har', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: text
      });
      const data = await res.json();
      if (res.ok && data.status === 'ok') {
        statusEl.className = 'msg msg-ok';
        statusEl.textContent = 'HAR credentials extracted and saved! Actor: ' + (data.actor_id || 'n/a') + ' · Target: ' + (data.target_id || 'n/a');
        showToast('HAR imported successfully', false);
        setTimeout(() => location.reload(), 1100);
      } else {
        statusEl.className = 'msg msg-err';
        statusEl.textContent = data.error ? data.error.message : 'Failed to import HAR';
        showToast('HAR import failed', true);
      }
    } catch (err) {
      statusEl.className = 'msg msg-err';
      statusEl.textContent = 'Error reading file: ' + err.message;
    }
  }

  const dropzoneEl = document.getElementById('har-dropzone');
  if (dropzoneEl) {
    dropzoneEl.addEventListener('dragover', (e) => {
      e.preventDefault(); e.stopPropagation(); dropzoneEl.classList.add('drag');
    });
    dropzoneEl.addEventListener('dragleave', (e) => {
      e.preventDefault(); e.stopPropagation(); dropzoneEl.classList.remove('drag');
    });
    dropzoneEl.addEventListener('drop', (e) => {
      e.preventDefault(); e.stopPropagation(); dropzoneEl.classList.remove('drag');
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
        handleHarFile(e.dataTransfer.files[0]);
      }
    });
  }

  document.getElementById('har-file')?.addEventListener('change', (e) => {
    if (e.target.files && e.target.files[0]) handleHarFile(e.target.files[0]);
  });

  document.getElementById('fb-cfg-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const statusEl = document.getElementById('cfg-status');
    const form = e.target;
    const rawCookie = form.cookie.value ? form.cookie.value.replace(/[\\r\\n]+/g, ' ').trim() : '';
    const payload = {
      base_url: form.base_url.value,
      enabled: form.enabled.value === 'true',
      auto_translate: form.auto_translate.value === 'true',
      user_id: form.user_id.value || undefined,
      actor_id: form.actor_id.value || undefined,
      target_id: form.target_id.value || undefined,
      business_id: form.business_id.value || undefined,
      fb_dtsg: form.fb_dtsg.value || undefined,
      access_token: form.access_token.value || undefined,
      cookie: rawCookie || undefined,
    };

    try {
      const res = await fetch(NS + '/v1/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (res.ok) {
        statusEl.className = 'msg msg-ok';
        statusEl.textContent = 'Configuration updated successfully!';
        showToast('Configuration saved', false);
        setTimeout(() => location.reload(), 900);
      } else {
        statusEl.className = 'msg msg-err';
        statusEl.textContent = data.error ? data.error.message : 'Save failed';
        showToast('Save failed', true);
      }
    } catch (err) {
      statusEl.className = 'msg msg-err';
      statusEl.textContent = 'Network error: ' + err.message;
    }
  });

  async function publishFeedStatus(btn) {
    const msg = (document.getElementById('pubFeedMessage')?.value || '').trim();
    const target_id = (document.getElementById('pubFeedTarget')?.value || '').trim() || undefined;
    const schedParsed = parseScheduleInput(document.getElementById('pubFeedSchedule')?.value || '');
    const out = document.getElementById('studio-output');
    if (!msg) { showToast('Enter a status message', true); return; }
    if (!schedParsed.ok) { showToast(schedParsed.error, true); return; }
    if (btn) btn.disabled = true;
    try {
      const res = await fetch(NS + '/v1/publish/status', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: msg, target_id, scheduled_publish_time: schedParsed.value })
      });
      const data = await res.json();
      if (out) out.textContent = JSON.stringify(data, null, 2);
      showToast(res.ok ? 'Feed post published!' : 'Publish failed', !res.ok);
    } catch (err) {
      if (out) out.textContent = 'Error: ' + err.message;
      showToast('Publish error: ' + err.message, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const res = String(reader.result || '');
        const comma = res.indexOf(',');
        resolve(comma >= 0 ? res.slice(comma + 1) : res);
      };
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(file);
    });
  }

  async function publishVideoOrReel(btn) {
    const path = (document.getElementById('pubVideoPath')?.value || '').trim();
    const fileInput = document.getElementById('pubVideoFile');
    const file = fileInput && fileInput.files && fileInput.files[0];
    const publish_type = document.getElementById('pubVideoType')?.value || 'REEL';
    const title = (document.getElementById('pubVideoTitle')?.value || '').trim() || 'New Reel';
    const description = (document.getElementById('pubVideoDesc')?.value || '').trim();
    const target_id = (document.getElementById('pubVideoTarget')?.value || '').trim() || undefined;
    const schedParsed = parseScheduleInput(document.getElementById('pubVideoSchedule')?.value || '');
    const enable_auto_translate = !!document.getElementById('pubAutoTranslate')?.checked;
    const translated_languages = Array.from(document.querySelectorAll('.dub-lang-chk:checked')).map((el) => el.value);
    const out = document.getElementById('studio-output');

    if (!path && !file) { showToast('Provide a local video_path or pick a video file', true); return; }
    if (!schedParsed.ok) { showToast(schedParsed.error, true); return; }
    if (btn) btn.disabled = true;
    try {
      const payload = {
        publish_type, title, description, target_id,
        scheduled_publish_time: schedParsed.value, enable_auto_translate,
        translated_languages: enable_auto_translate && translated_languages.length ? translated_languages : undefined
      };
      if (path) {
        payload.video_path = path;
      } else if (file) {
        payload.file_name = file.name;
        payload.video_base64 = await fileToBase64(file);
      }
      const res = await fetch(NS + '/v1/upload/video', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (out) out.textContent = JSON.stringify(data, null, 2);
      showToast(res.ok ? ('Uploaded & published ' + publish_type + '!') : 'Upload failed', !res.ok);
    } catch (err) {
      if (out) out.textContent = 'Error: ' + err.message;
      showToast('Upload error: ' + err.message, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function deletePublishedObject(btn) {
    const object_id = (document.getElementById('delObjectId')?.value || '').trim();
    const out = document.getElementById('studio-output');
    if (!object_id) { showToast('Enter an Object / Video / Post ID', true); return; }
    if (!confirm('Delete Facebook object ' + object_id + '?')) return;
    if (btn) btn.disabled = true;
    try {
      const res = await fetch(NS + '/v1/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ object_id })
      });
      const data = await res.json();
      if (out) out.textContent = JSON.stringify(data, null, 2);
      showToast(res.ok ? 'Object deleted' : 'Delete failed', !res.ok);
    } catch (err) {
      if (out) out.textContent = 'Error: ' + err.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function applyTargetId(id) {
    const input = document.getElementById('target_id');
    if (input) {
      input.value = id;
      input.scrollIntoView({ behavior: 'smooth', block: 'center' });
      showToast('Target ID filled: ' + id + ' (click Save Configuration)', false);
    }
  }

  async function fetchScopes() {
    const box = document.getElementById('scopes-box');
    const cards = document.getElementById('scopes-cards');
    box.textContent = 'Fetching scopes...';
    if (cards) cards.textContent = '';
    try {
      const res = await fetch(NS + '/v1/scopes');
      const data = await res.json();
      box.textContent = JSON.stringify(data, null, 2);
      if (cards && Array.isArray(data.scopes)) {
        data.scopes.forEach((sc) => {
          const row = document.createElement('div');
          row.className = 'scope-card';
          const info = document.createElement('div');
          const title = document.createElement('strong');
          title.textContent = (sc.name || 'Page') + ' (' + (sc.type || 'PAGE') + ')';
          const sub = document.createElement('div');
          sub.className = 'hint';
          sub.textContent = 'ID: ' + (sc.id || '') + ' · Capabilities: ' + ((sc.capabilities || []).join(', '));
          info.appendChild(title);
          info.appendChild(sub);
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn btn-secondary btn-sm';
          btn.textContent = 'Use Target ID';
          btn.onclick = () => applyTargetId(String(sc.id || ''));
          row.appendChild(info);
          row.appendChild(btn);
          cards.appendChild(row);
        });
      }
      showToast(res.ok ? 'Scopes loaded' : 'Failed to fetch scopes', !res.ok);
    } catch (err) {
      box.textContent = 'Error: ' + err.message;
    }
  }

  async function discoverPageToken() {
    const box = document.getElementById('scopes-box');
    box.textContent = 'Probing Meta Business Suite for Page Access Token...';
    try {
      const res = await fetch(NS + '/v1/token');
      const data = await res.json();
      box.textContent = JSON.stringify(data, null, 2);
      showToast(res.ok ? 'Page Access Token discovered!' : 'No token discovered', !res.ok);
    } catch (err) {
      box.textContent = 'Error: ' + err.message;
    }
  }

  async function probeHealth() {
    const box = document.getElementById('scopes-box');
    try {
      const res = await fetch(NS + '/v1/health');
      const data = await res.json();
      box.textContent = JSON.stringify(data, null, 2);
      showToast('Health check: ' + (data.status || 'ok'), !res.ok);
    } catch (err) {
      box.textContent = 'Error: ' + err.message;
    }
  }
"""
