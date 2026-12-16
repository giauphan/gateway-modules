//! Embedded Zero-CDN Dashboard JavaScript Actions & Auth Helpers.

pub const DASHBOARD_ACTIONS_JS: &str = r#"
const BASE = (() => {
  const p = (window.location.pathname || '').replace(/\/+$/, '');
  for (const sfx of ['/tasks/ui', '/v1/config-page', '/config-page', '/settings', '/config', '/ui']) {
    if (p.endsWith(sfx)) return p.slice(0, -sfx.length);
  }
  if (p.startsWith('/custom/') || p.startsWith('/modules/')) return p;
  return '';
})();

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;'
}[c]));

const escJs = s => esc(String(s ?? '').replace(/\\/g, '\\\\').replace(/'/g, "\\'"));

function switchColabTab(tab) {
  for (const t of ['tasks', 'workers', 'accounts', 'logs', 'all']) {
    const btn = document.getElementById('tab-btn-' + t);
    if (btn) btn.classList.toggle('active', t === tab);
  }
  document.querySelectorAll('.tab-section').forEach(sec => {
    const secTab = sec.getAttribute('data-tab');
    const visible = (tab === 'all') || (secTab === tab) || (tab === 'workers' && secTab === 'logs');
    sec.classList.toggle('hidden', !visible);
  });
}

function getSessionAdminToken() {
  const input = document.getElementById('admin-api-token');
  const fromInput = input ? input.value.trim() : '';
  if (fromInput) return fromInput;
  try { return (sessionStorage.getItem('colab_cron_admin_token') || '').trim(); } catch (_) { return ''; }
}

function setSessionAdminToken(val) {
  try {
    const clean = String(val || '').trim();
    if (clean) sessionStorage.setItem('colab_cron_admin_token', clean);
    else sessionStorage.removeItem('colab_cron_admin_token');
  } catch (_) {}
}

function authHeaders(extra) {
  const h = Object.assign({}, extra || {});
  const tok = getSessionAdminToken();
  if (tok) {
    h['X-Admin-Token'] = tok;
    h['Authorization'] = `Bearer ${tok}`;
  }
  return h;
}

function apiUrl(sub) { return `${BASE}${sub}`; }
function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(() => { el.style.display = 'none'; }, 3200);
}
async function postJson(path, payload) {
  const res = await fetch(apiUrl(path), {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload || {})
  });
  const data = await res.json();
  if (!res.ok) {
    const err = new Error(data.error || JSON.stringify(data));
    err.status = res.status;
    throw err;
  }
  return data;
}
async function getJson(path) {
  const res = await fetch(apiUrl(path), { headers: authHeaders() });
  const data = await res.json();
  if (!res.ok) {
    const err = new Error(data.error || JSON.stringify(data));
    err.status = res.status;
    throw err;
  }
  return data;
}

async function createColabTask(runImmediately) {
  try {
    const title = document.getElementById('task-title').value.trim();
    const pipeline_id = document.getElementById('task-pipeline').value.trim();
    const required_gpu = document.getElementById('task-gpu').value.trim();
    const command = document.getElementById('task-cmd').value.trim();
    if (!command && !pipeline_id) {
      toast('Enter a command or select a pipeline');
      return;
    }
    const payload = { run_immediately: !!runImmediately };
    if (title) payload.title = title;
    if (command) payload.command = command;
    if (pipeline_id) payload.pipeline_id = pipeline_id;
    if (required_gpu) payload.required_gpu = required_gpu;
    const task = await postJson('/tasks/create', payload);
    document.getElementById('task-title').value = '';
    document.getElementById('task-cmd').value = '';
    toast(`Task ${task.id} (${task.status})`);
    await refreshAll();
    if (runImmediately) await inspectColabTask(task.id);
  } catch (e) { toast('Error: ' + e.message); }
}

async function runColabTask(id) {
  if (!id) return;
  try {
    const task = await postJson('/tasks/run', { id });
    toast(`Dispatched ${task.id} -> ${task.run_id || task.status}`);
    await refreshAll();
    await inspectColabTask(id);
  } catch (e) { toast('Error: ' + e.message); }
}

async function cancelColabTask(id) {
  try {
    await postJson('/tasks/cancel', { id });
    toast(`Cancelled ${id}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function deleteColabTask(id) {
  try {
    await postJson('/tasks/delete', { id });
    if (document.getElementById('task-edit-id').value === id) closeTaskInspector();
    toast(`Deleted ${id}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function inspectColabTask(id) {
  try {
    const t = await getJson('/tasks/get?id=' + encodeURIComponent(id));
    document.getElementById('task-edit-id').value = t.id;
    document.getElementById('task-edit-title').value = t.title || '';
    document.getElementById('task-edit-status').value = t.status || 'pending';
    document.getElementById('task-edit-cmd').value = t.command || '';
    const lines = [];
    if (t.run_id) lines.push(`Run ID: ${t.run_id} | Worker: ${t.worker_id || '(queued)'}`);
    if (t.error_message) lines.push(`ERROR: ${t.error_message}`);
    if (t.result_text) lines.push(t.result_text);
    document.getElementById('task-inspector-out').textContent = lines.join('\n\n') || '(No execution output yet)';
    document.getElementById('task-inspector').style.display = 'block';
  } catch (e) { toast('Error: ' + e.message); }
}

function closeTaskInspector() {
  document.getElementById('task-inspector').style.display = 'none';
}

async function saveColabTaskEdits() {
  const id = document.getElementById('task-edit-id').value;
  try {
    await postJson('/tasks/update', {
      id,
      title: document.getElementById('task-edit-title').value.trim(),
      status: document.getElementById('task-edit-status').value,
      command: document.getElementById('task-edit-cmd').value.trim()
    });
    toast(`Saved ${id}`);
    await refreshAll();
    await inspectColabTask(id);
  } catch (e) { toast('Error: ' + e.message); }
}

const PRESET_PIPELINES = {
  rust_ci: {
    id: 'rust-multi-colab-ci',
    name: 'Rust CI Build & Test',
    repo_url: 'https://github.com/example/my-rust-repo',
    default_branch: 'main',
    jobs: [
      { id: 'lint', name: 'Clippy & Fmt', runs_on: ['colab'], steps: [{ name: 'Checkout', kind: 'checkout' }, { name: 'Clippy', kind: 'shell', command: 'cargo clippy --all-targets -- -D warnings' }] },
      { id: 'test', name: 'Unit & Integration Tests', needs: ['lint'], runs_on: ['colab'], matrix: { profile: ['dev', 'release'] }, steps: [{ name: 'Checkout', kind: 'checkout' }, { name: 'Test', kind: 'shell', command: 'cargo test' }] }
    ]
  },
  gpu_ml: {
    id: 'pytorch-gpu-ci',
    name: 'PyTorch Multi-Colab GPU Eval',
    repo_url: 'https://github.com/example/ml-pipeline',
    default_branch: 'main',
    jobs: [
      { id: 'prepare', name: 'Prepare Dataset', runs_on: ['colab'], steps: [{ name: 'Checkout', kind: 'checkout' }, { name: 'Restore Cache', kind: 'cache_restore', params: { key: 'datasets', path: './data' } }] },
      { id: 'train', name: 'Train & Eval on T4', needs: ['prepare'], runs_on: ['colab', 'gpu'], required_gpu: 'T4', steps: [{ name: 'Run GPU Bench', kind: 'shell', command: 'nvidia-smi && python3 -m pytest tests/' }] }
    ]
  }
};

let ACTIVE_PIPELINE_PRESET = '';
function syncPipelinePresetHighlight(activeKey) {
  ACTIVE_PIPELINE_PRESET = activeKey || '';
  for (const k of Object.keys(PRESET_PIPELINES)) {
    const btn = document.getElementById('pipe-preset-' + k);
    if (btn) {
      const isAct = k === ACTIVE_PIPELINE_PRESET;
      btn.classList.toggle('active', isAct);
      btn.setAttribute('aria-pressed', isAct ? 'true' : 'false');
    }
  }
}

function loadPreset(key) {
  const preset = PRESET_PIPELINES[key];
  if (!preset) return;
  const el = document.getElementById('pipeline-json');
  if (el) el.value = JSON.stringify(preset, null, 2);
  syncPipelinePresetHighlight(key);
  toast(`Loaded pipeline template: ${preset.name}`);
}

function onPipelineJsonManualInput() {
  const el = document.getElementById('pipeline-json');
  if (!el) return;
  const cur = el.value.trim();
  let matched = '';
  for (const [k, v] of Object.entries(PRESET_PIPELINES)) {
    if (JSON.stringify(v, null, 2).trim() === cur) {
      matched = k;
      break;
    }
  }
  syncPipelinePresetHighlight(matched);
}

async function savePipeline() {
  try {
    const obj = JSON.parse(document.getElementById('pipeline-json').value);
    await postJson('/pipelines/upsert', obj);
    toast('Pipeline saved');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function triggerPipeline(id) {
  try {
    const res = await postJson('/pipelines/trigger', { pipeline_id: id, actor: 'ui' });
    toast('Triggered ' + res.run.id);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function deletePipeline(id) {
  try {
    await postJson('/pipelines/delete', { pipeline_id: id });
    toast('Deleted pipeline ' + id);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function saveCronJob() {
  try {
    await postJson('/cron/upsert', {
      id: document.getElementById('cron-id').value.trim(),
      name: document.getElementById('cron-name').value.trim(),
      pipeline_id: document.getElementById('cron-pipeline').value.trim(),
      schedule: document.getElementById('cron-expr').value.trim(),
      overlap_policy: document.getElementById('cron-overlap').value,
      enabled: true
    });
    toast('Cronjob saved');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function evaluateCron() {
  try {
    const res = await postJson('/cron/evaluate', {
      expression: document.getElementById('cron-expr').value.trim(),
      count: 5
    });
    document.getElementById('cron-preview').textContent = 'Next UTC runs: ' + res.next_utc.join(' | ');
  } catch (e) {
    document.getElementById('cron-preview').textContent = 'Invalid cron: ' + e.message;
  }
}

async function toggleCron(id, enabled) {
  try {
    await postJson('/cron/toggle', { cron_id: id, enabled });
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function runTickNow() {
  try {
    const res = await postJson('/tick', {});
    toast(`Tick: cron=${res.report.cron_triggered}, promoted=${res.report.jobs_promoted}, failovers=${res.report.stale_failovers}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function registerWorkerUi() {
  try {
    const labels = document.getElementById('wk-labels').value.split(',').map(s => s.trim()).filter(Boolean);
    await postJson('/workers/register', {
      id: document.getElementById('wk-id').value.trim(),
      name: document.getElementById('wk-name').value.trim(),
      account_label: document.getElementById('wk-acct').value.trim(),
      gpu_type: document.getElementById('wk-gpu').value,
      transport_mode: document.getElementById('wk-mode').value,
      endpoint_url: document.getElementById('wk-url').value.trim() || null,
      labels
    });
    toast('Colab worker registered');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function removeWorker(id) {
  try {
    await postJson('/workers/remove', { worker_id: id });
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function downloadNotebook() {
  try {
    const rawWid = document.getElementById('nb-worker-id').value.trim() || 'colab-worker-1';
    const wid = encodeURIComponent(rawWid);
    const acct = encodeURIComponent(document.getElementById('nb-account-label').value.trim() || 'google-acct-1');
    const orch = encodeURIComponent(document.getElementById('nb-orch-url').value.trim() || window.location.origin + BASE);
    const labels = encodeURIComponent(document.getElementById('nb-labels').value.trim() || 'colab,gpu');
    const nb = await getJson(`/notebooks/colab-worker.ipynb?worker_id=${wid}&account_label=${acct}&orchestrator_url=${orch}&labels=${labels}`);
    const blob = new Blob([JSON.stringify(nb, null, 2)], { type: 'application/x-ipynb+json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `Colab_CI_Worker_${rawWid}.ipynb`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } catch (e) { toast('Error: ' + e.message); }
}

async function previewBootstrap() {
  const wid = encodeURIComponent(document.getElementById('nb-worker-id').value.trim() || 'colab-worker-1');
  const acct = encodeURIComponent(document.getElementById('nb-account-label').value.trim() || 'google-acct-1');
  const orch = document.getElementById('nb-orch-url').value.trim() || (window.location.origin + BASE);
  const labels = encodeURIComponent(document.getElementById('nb-labels').value.trim() || 'colab,gpu');
  document.getElementById('colab-oneliner').textContent = `!curl -sSL -H "X-Admin-Token: $COLAB_CRON_ADMIN_TOKEN" "${orch.replace(/\/$/, '')}/bootstrap.py?worker_id=${wid}&account_label=${acct}&orchestrator_url=${encodeURIComponent(orch)}&labels=${labels}" | python3 -`;
}
"#;
