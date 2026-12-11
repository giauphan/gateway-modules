//! Embedded Zero-CDN Dashboard JavaScript Controller.

pub const DASHBOARD_JS: &str = r#"
const BASE = (() => {
  const p = window.location.pathname;
  if (p.endsWith('/ui')) return p.slice(0, -3);
  if (p.endsWith('/')) return p.slice(0, -1);
  return '';
})();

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
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || {})
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || JSON.stringify(data));
  return data;
}
async function getJson(path) {
  const res = await fetch(apiUrl(path));
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || JSON.stringify(data));
  return data;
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

function downloadNotebook() {
  const wid = encodeURIComponent(document.getElementById('nb-worker-id').value.trim() || 'colab-worker-1');
  const acct = encodeURIComponent(document.getElementById('nb-account-label').value.trim() || 'google-acct-1');
  const orch = encodeURIComponent(document.getElementById('nb-orch-url').value.trim() || window.location.origin + BASE);
  const labels = encodeURIComponent(document.getElementById('nb-labels').value.trim() || 'colab,gpu');
  window.open(apiUrl(`/notebooks/colab-worker.ipynb?worker_id=${wid}&account_label=${acct}&orchestrator_url=${orch}&labels=${labels}`), '_blank');
}

async function previewBootstrap() {
  const wid = encodeURIComponent(document.getElementById('nb-worker-id').value.trim() || 'colab-worker-1');
  const acct = encodeURIComponent(document.getElementById('nb-account-label').value.trim() || 'google-acct-1');
  const orch = document.getElementById('nb-orch-url').value.trim() || (window.location.origin + BASE);
  const labels = encodeURIComponent(document.getElementById('nb-labels').value.trim() || 'colab,gpu');
  document.getElementById('colab-oneliner').textContent = `!curl -sSL "${orch.replace(/\/$/, '')}/bootstrap.py?worker_id=${wid}&account_label=${acct}&orchestrator_url=${encodeURIComponent(orch)}&labels=${labels}" | python3 -`;
}

async function saveColabAccount() {
  try {
    const rawUnits = document.getElementById('acc-units').value.trim();
    await postJson('/accounts/upsert', {
      id: document.getElementById('acc-id').value.trim(),
      email: document.getElementById('acc-email').value.trim() || null,
      colab_profile: document.getElementById('acc-profile').value.trim(),
      auth_mode: document.getElementById('acc-mode').value,
      access_token: document.getElementById('acc-token').value || null,
      preferred_gpu: document.getElementById('acc-gpu').value,
      subscription_tier: document.getElementById('acc-tier').value,
      compute_units: rawUnits ? Number(rawUnits) : null,
      high_ram: document.getElementById('acc-highram').checked,
      background_execution: document.getElementById('acc-bgexec').checked
    });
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
    const payload = {};
    const cid = document.getElementById('oauth-cid').value.trim();
    const csec = document.getElementById('oauth-csec').value.trim();
    if (cid) payload.oauth_client_id = cid;
    if (csec) payload.oauth_client_secret = csec;
    await postJson('/config', payload);
    document.getElementById('oauth-csec').value = '';
    toast('OAuth2 client config saved');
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
      toast(res.bundle.access_token ? `Copied access token for ${id}` : `No OAuth token; copied CLI login cmd`);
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

window.addEventListener('message', (ev) => {
  if (ev.data && ev.data.type === 'colab_oauth_done') {
    toast(`Connected Google account ${ev.data.account_id}`);
    refreshAll();
  }
});

async function saveGithubLink() {
  try {
    const accounts = document.getElementById('gh-accounts').value.split(',').map(s => s.trim()).filter(Boolean);
    await postJson('/github-links/upsert', {
      id: document.getElementById('gh-link-id').value.trim(),
      repo_full_name: document.getElementById('gh-repo').value.trim(),
      pipeline_id: document.getElementById('gh-pipeline').value.trim(),
      colab_account_ids: accounts,
      branch_filter: document.getElementById('gh-branch').value.trim() || '*',
      webhook_secret_name: document.getElementById('gh-secret').value.trim() || null,
      auto_provision_runtime: document.getElementById('gh-autoprov').checked
    });
    toast('GitHub repo link saved');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function deleteGithubLink(id) {
  try {
    await postJson('/github-links/delete', { link_id: id });
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function saveSecret() {
  try {
    await postJson('/secrets/set', {
      name: document.getElementById('sec-name').value.trim(),
      value: document.getElementById('sec-val').value
    });
    document.getElementById('sec-val').value = '';
    toast('Secret saved (write-only)');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function viewRunLogs(runId) {
  try {
    const res = await getJson('/runs/get?run_id=' + encodeURIComponent(runId));
    const lines = [];
    for (const j of res.run.job_executions) {
      lines.push(`=== Job ${j.job_id} (${j.matrix_label}) | status=${j.status} | worker=${j.assigned_worker_id || '-'} ===`);
      for (const l of j.logs) lines.push(`[${l.stream}] ${l.message}`);
      if (j.failure_reason) lines.push(`FAILURE: ${j.failure_reason}`);
    }
    document.getElementById('run-logs-box').textContent = lines.join('\n') || '(No logs captured yet)';
  } catch (e) { toast('Error: ' + e.message); }
}

async function cancelRun(runId) {
  try {
    await postJson('/runs/cancel', { run_id: runId });
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

function badgeClass(st) {
  const s = String(st).toLowerCase();
  if (['online','succeeded'].includes(s)) return 'b-ok';
  if (['busy','running','dispatched','queued','draining','pending'].includes(s)) return 'b-info';
  if (['cooldown','partially_failed'].includes(s)) return 'b-warn';
  if (['failed','offline','cancelled'].includes(s)) return 'b-err';
  return 'b-muted';
}

async function refreshAll() {
  try {
    const [mRes, wRes, pRes, cRes, rRes, sRes, aRes, gRes] = await Promise.all([
      getJson('/metrics'), getJson('/workers/list'), getJson('/pipelines/list'),
      getJson('/cron/list'), getJson('/runs/list?limit=15'), getJson('/secrets/list'),
      getJson('/accounts/list'), getJson('/github-links/list')
    ]);
    const m = mRes.metrics;
    document.getElementById('kpi-workers').textContent = `${m.online_workers + m.busy_workers}/${m.total_workers}`;
    document.getElementById('kpi-slots').textContent = `${m.used_slots}/${m.total_slots}`;
    document.getElementById('kpi-cron').textContent = `${m.enabled_cron_jobs}/${m.total_cron_jobs}`;
    document.getElementById('kpi-runs').textContent = `${m.active_runs} active / ${m.succeeded_runs} ok`;
    document.getElementById('kpi-failovers').textContent = `${m.total_failovers}`;

    document.getElementById('workers-tbody').innerHTML = wRes.workers.map(w => `
      <tr>
        <td><b>${w.id}</b><br><small>${w.account_label}</small></td>
        <td><span class="badge b-info">${w.gpu_type}</span><br><small>${w.labels.join(', ')}</small></td>
        <td>${w.transport_mode}</td>
        <td><span class="badge ${badgeClass(w.status)}">${w.status}</span></td>
        <td>${w.active_jobs}/${w.max_concurrent_jobs}</td>
        <td><button class="danger" onclick="removeWorker('${w.id}')">Remove</button></td>
      </tr>`).join('') || '<tr><td colspan="6">No Colab workers registered yet.</td></tr>';

    document.getElementById('pipelines-tbody').innerHTML = pRes.pipelines.map(p => `
      <tr>
        <td><b>${p.id}</b><br><small>${p.name}</small></td>
        <td>${p.default_branch}</td>
        <td>${p.jobs.length} jobs</td>
        <td>
          <button class="ok" onclick="triggerPipeline('${p.id}')">Trigger</button>
          <button class="danger" onclick="deletePipeline('${p.id}')">Del</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="4">No pipelines configured.</td></tr>';

    document.getElementById('cron-tbody').innerHTML = cRes.cron_jobs.map(c => `
      <tr>
        <td><b>${c.id}</b><br><small>${c.pipeline_id}</small></td>
        <td><code>${c.schedule}</code><br><small>${c.overlap_policy}</small></td>
        <td>${new Date(c.next_run_at * 1000).toISOString()}</td>
        <td>${c.run_count} runs / ${c.failure_count} fail</td>
        <td>
          <button class="sec" onclick="toggleCron('${c.id}', ${!c.enabled})">${c.enabled ? 'Pause' : 'Enable'}</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="5">No cronjobs configured.</td></tr>';

    document.getElementById('runs-tbody').innerHTML = rRes.runs.map(r => `
      <tr>
        <td><code>${r.id}</code><br><small>${r.pipeline_id} (${r.branch})</small></td>
        <td><span class="badge ${badgeClass(r.status)}">${r.status}</span></td>
        <td>${r.job_executions.map(j => `${j.job_id}:${j.status}`).join(', ')}</td>
        <td>
          <button class="sec" onclick="viewRunLogs('${r.id}')">Logs</button>
          <button class="danger" onclick="cancelRun('${r.id}')">Cancel</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="4">No runs yet.</td></tr>';

    document.getElementById('secrets-list').textContent = sRes.secrets.map(s => `${s.name} (len=${s.value_length})`).join(', ') || '(none)';

    const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    document.getElementById('accounts-tbody').innerHTML = aRes.accounts.map(a => `
      <tr>
        <td><b>${esc(a.id)}</b><br><small>${esc(a.email || a.colab_profile)}</small></td>
        <td>${esc(a.auth_mode)} · <span class="badge b-info">${esc(a.preferred_gpu)}</span></td>
        <td>${esc(a.subscription_tier)} (${a.session_policy ? `${a.session_policy.active_sessions}/${a.session_policy.max_sessions} sess` : `${a.active_runtime_names.length} rt`})${a.session_policy?.high_ram ? ' · <span class="badge b-warn">High-RAM</span>' : ''}${a.session_policy?.background_execution_enabled ? ' · <span class="badge b-ok">BgExec</span>' : ''}${a.compute_units != null ? ` · <small>${esc(a.compute_units)}u</small>` : ''}</td>
        <td>
          <button class="sec" onclick="verifyAccount('${esc(a.id)}')">Verify</button>
          <button class="ok" onclick="provisionRuntime('${esc(a.id)}')">Provision</button>
          <button class="sec" onclick="copyAccountToken('${esc(a.id)}')">Copy Token</button>
          <button class="sec" onclick="copyCliLoginCmd('${esc(a.id)}')">CLI Login</button>
          ${a.has_refresh_token ? `<button class="sec" onclick="refreshAccountToken('${esc(a.id)}')">Refresh</button>` : ''}
          <button class="danger" onclick="deleteAccount('${esc(a.id)}')">Del</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="4">No Google Colab accounts configured.</td></tr>';

    document.getElementById('gh-links-tbody').innerHTML = gRes.github_links.map(g => `
      <tr>
        <td><b>${esc(g.id)}</b><br><small>${esc(g.repo_full_name)}</small></td>
        <td>${esc(g.pipeline_id)} (${esc(g.branch_filter)})</td>
        <td>${g.colab_account_ids.map(esc).join(', ')}${g.auto_provision_runtime ? ' · <span class="badge b-ok">auto</span>' : ''}</td>
        <td><button class="danger" onclick="deleteGithubLink('${esc(g.id)}')">Del</button></td>
      </tr>`).join('') || '<tr><td colspan="4">No GitHub repo links configured.</td></tr>';
  } catch (e) { console.error(e); }
}

loadPreset('rust_ci');
previewBootstrap();
refreshAll();
setInterval(refreshAll, 8000);
"#;
