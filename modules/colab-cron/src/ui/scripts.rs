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

function loadPreset(key) {
  document.getElementById('pipeline-json').value = JSON.stringify(PRESET_PIPELINES[key], null, 2);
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

async function saveColabAccount() {
  try {
    const rawUnits = document.getElementById('acc-units').value.trim();
    const tierVal = document.getElementById('acc-tier').value;
    const payload = {
      id: document.getElementById('acc-id').value.trim(),
      email: document.getElementById('acc-email').value.trim() || null,
      colab_profile: document.getElementById('acc-profile').value.trim(),
      auth_mode: document.getElementById('acc-mode').value,
      access_token: document.getElementById('acc-token').value || null,
      preferred_gpu: document.getElementById('acc-gpu').value,
      compute_units: rawUnits ? Number(rawUnits) : null,
      high_ram: document.getElementById('acc-highram').checked,
      background_execution: document.getElementById('acc-bgexec').checked
    };
    if (tierVal) payload.subscription_tier = tierVal;
    await postJson('/accounts/upsert', payload);
    document.getElementById('acc-token').value = '';
    toast('Colab account saved');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function verifyAccount(id) {
  try {
    const res = await postJson('/accounts/verify', { account_id: id });
    toast(`Verified ${id}: ${res.account.subscription_tier}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function provisionRuntime(id) {
  try {
    const res = await postJson('/accounts/runtimes/provision', { account_id: id });
    toast(`Provisioned ${res.runtime.name}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function deleteAccount(id) {
  try {
    await postJson('/accounts/delete', { account_id: id });
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function saveOAuthConfig() {
  try {
    const cidEl = document.getElementById('oauth-cid');
    const csecEl = document.getElementById('oauth-csec');
    const cid = cidEl.value.trim();
    const csec = csecEl.value.trim();
    const patch = {};
    if (cid) patch.oauth_client_id = cid;
    if (csec) patch.oauth_client_secret = csec;
    if (!Object.keys(patch).length) {
      toast('Enter a Client ID or Client Secret to update');
      return;
    }
    await postJson('/config', patch);
    csecEl.value = '';
    delete cidEl.dataset.dirty;
    toast('OAuth2 client config saved');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function startGoogleOAuthLogin() {
  try {
    const accId = document.getElementById('acc-id').value.trim() || `acct-${Date.now()}`;
    const gpu = document.getElementById('acc-gpu').value;
    const redirectUri = `${window.location.origin}${BASE}/oauth/callback`;
    const res = await postJson('/oauth/start', { account_id: accId, redirect_uri: redirectUri, preferred_gpu: gpu });
    window.open(res.oauth.auth_url, 'colab_oauth', 'width=540,height=680');
    toast('Opened Google login popup...');
  } catch (e) { toast('Error: ' + e.message); }
}

async function importCliProfiles() {
  try {
    const res = await postJson('/accounts/import-cli', {});
    toast(`Imported ${res.count} colab-cli profile(s)`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function copyAccountToken(id) {
  try {
    const res = await postJson('/accounts/token', { account_id: id });
    const tok = res.bundle.access_token || res.bundle.cli_login_cmd;
    if (navigator.clipboard && tok) {
      await navigator.clipboard.writeText(tok);
      toast(res.bundle.access_token ? `Copied access token for ${id}` : 'No OAuth token; copied CLI login cmd');
    } else {
      toast(tok || 'No token stored');
    }
  } catch (e) { toast('Error: ' + e.message); }
}

async function copyCliLoginCmd(id) {
  try {
    const res = await postJson('/accounts/token', { account_id: id });
    const cmd = res.bundle.cli_login_cmd;
    if (navigator.clipboard) await navigator.clipboard.writeText(cmd);
    toast(`Copied: ${cmd}`);
  } catch (e) { toast('Error: ' + e.message); }
}

async function refreshAccountToken(id) {
  try {
    await postJson('/accounts/refresh', { account_id: id });
    toast(`Refreshed OAuth token for ${id}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}
"#;
