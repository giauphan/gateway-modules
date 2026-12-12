//! Embedded Zero-CDN Dashboard JavaScript: 1-Click GitHub Actions Self-Hosted Runner Helpers.

pub const DASHBOARD_GH_RUNNER_JS: &str = r#"
let LAST_GH_RUNNER_BUNDLE = null;
let LAST_GH_RUNNER_BATCH = [];

const GH_RUNNER_TEMPLATES = {
  org_cpu: { repo: 'giauphan-kingking', gpu: 'CPU', labels: 'self-hosted,linux,colab,cpu', name: 'colab-cpu-worker' },
  rust_cpu: { repo: '', gpu: 'CPU', labels: 'self-hosted,linux,colab,rust', name: 'colab-rust-ci' },
  android_cpu: { repo: 'giauphan-kingking', gpu: 'CPU', labels: 'self-hosted,linux,colab,android', name: 'colab-android-ci' },
  gpu_t4: { repo: '', gpu: 'T4', labels: 'self-hosted,linux,colab,gpu,t4', name: 'colab-gpu-t4' }
};

function applyGhRunnerTemplate(key) {
  const t = GH_RUNNER_TEMPLATES[key];
  if (!t) return;
  const repoEl = document.getElementById('ghr-repo');
  const gpuEl = document.getElementById('ghr-gpu');
  const labelsEl = document.getElementById('ghr-labels');
  const nameEl = document.getElementById('ghr-name');
  if (repoEl && t.repo) repoEl.value = t.repo;
  if (gpuEl) gpuEl.value = t.gpu;
  if (labelsEl) labelsEl.value = t.labels;
  if (nameEl) nameEl.value = t.name;
  saveGhRunnerTemplateLocal();
  toast(`Applied template: ${t.name} (${t.gpu}) — paste your GitHub Runner Token`);
}

function saveGhRunnerTemplateLocal() {
  try {
    const data = {
      repo: (document.getElementById('ghr-repo') || {}).value || '',
      gpu: (document.getElementById('ghr-gpu') || {}).value || 'CPU',
      labels: (document.getElementById('ghr-labels') || {}).value || 'self-hosted,linux,colab,cpu',
      name: (document.getElementById('ghr-name') || {}).value || '',
      count: Number((document.getElementById('ghr-count') || {}).value || 2) || 2
    };
    localStorage.setItem('colab_cron_ghr_template', JSON.stringify(data));
  } catch (_) {}
}

function restoreGhRunnerTemplateLocal() {
  try {
    const raw = localStorage.getItem('colab_cron_ghr_template');
    if (!raw) return;
    const data = JSON.parse(raw);
    if (data.repo && document.getElementById('ghr-repo')) document.getElementById('ghr-repo').value = data.repo;
    if (data.gpu && document.getElementById('ghr-gpu')) document.getElementById('ghr-gpu').value = data.gpu;
    if (data.labels && document.getElementById('ghr-labels')) document.getElementById('ghr-labels').value = data.labels;
    if (data.name && document.getElementById('ghr-name')) document.getElementById('ghr-name').value = data.name;
    if (data.count && document.getElementById('ghr-count')) document.getElementById('ghr-count').value = String(data.count);
  } catch (_) {}
}

async function pasteGhRunnerToken() {
  try {
    if (!navigator.clipboard || !navigator.clipboard.readText) {
      toast('Press Ctrl+V in the GitHub Runner Token box');
      return;
    }
    const text = (await navigator.clipboard.readText() || '').trim();
    const el = document.getElementById('ghr-runner-token');
    if (el && text) {
      el.value = text;
      toast('Pasted GitHub Runner Token — click Launch or Download .ipynb');
    } else {
      toast('Clipboard is empty');
    }
  } catch (_) {
    toast('Clipboard blocked — press Ctrl+V in the token box');
  }
}

function syncGhRunnerAccountOptions(accounts) {
  const sel = document.getElementById('ghr-account');
  if (!sel || document.activeElement === sel) return;
  const current = sel.value;
  const opts = ['<option value="">(All Logged-In Accounts — Round-Robin)</option>'];
  for (const a of (accounts || [])) {
    const label = a.email ? `${a.id} (${a.email})` : a.id;
    opts.push(`<option value="${esc(a.id)}">${esc(label)}</option>`);
  }
  sel.innerHTML = opts.join('');
  if (current) sel.value = current;
}

function readGhRunnerPayload() {
  const regTok = ((document.getElementById('ghr-runner-token') || {}).value || '').trim();
  const payload = {
    repo_full_name: (document.getElementById('ghr-repo').value || '').trim(),
    runner_name: (document.getElementById('ghr-name').value || '').trim(),
    labels: (document.getElementById('ghr-labels').value || 'self-hosted,linux,colab,cpu').trim(),
    account_id: (document.getElementById('ghr-account').value || '').trim() || null,
    gpu: (document.getElementById('ghr-gpu').value || 'CPU'),
    github_secret_name: (document.getElementById('ghr-secret-name').value || 'GITHUB_TOKEN').trim(),
    ephemeral: Boolean((document.getElementById('ghr-ephemeral') || {}).checked),
    auto_provision: Boolean((document.getElementById('ghr-autoprov') || {}).checked)
  };
  if (regTok) payload.registration_token = regTok;
  return payload;
}

async function saveGhRunnerPatQuick() {
  try {
    const name = (document.getElementById('ghr-secret-name').value || 'GITHUB_TOKEN').trim();
    const valEl = document.getElementById('ghr-pat-val');
    const val = (valEl ? valEl.value : '').trim();
    if (!val) {
      toast('Paste a GitHub PAT (repo / admin:org scope) first');
      return;
    }
    await postJson('/secrets/set', { name, value: val });
    if (valEl) valEl.value = '';
    toast(`Saved write-only secret ${name}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

function downloadNotebookObj(bundle) {
  const blob = new Blob([JSON.stringify(bundle.notebook, null, 2)], { type: 'application/x-ipynb+json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `GitHub_Runner_${bundle.runner_name}.ipynb`;
  document.body.appendChild(a);
  a.click();
  a.remove();
}

function downloadBatchItemNotebook(idx) {
  const item = LAST_GH_RUNNER_BATCH[idx];
  if (!item || !item.bundle) return;
  downloadNotebookObj(item.bundle);
  toast(`Downloaded GitHub_Runner_${item.runner_name}.ipynb`);
}

function copyBatchItemCell(idx) {
  const item = LAST_GH_RUNNER_BATCH[idx];
  if (!item || !item.bundle) return;
  copyTextWithToast(item.bundle.colab_cell_snippet, `Copied Colab cell for ${item.runner_name}`, true);
}

function downloadAllBatchNotebooks() {
  for (const item of LAST_GH_RUNNER_BATCH) {
    if (item && item.bundle) downloadNotebookObj(item.bundle);
  }
  toast(`Downloaded ${LAST_GH_RUNNER_BATCH.length} runner notebook(s)`);
}

function renderGhRunnerBatchList(batch) {
  LAST_GH_RUNNER_BATCH = (batch && batch.launched) || [];
  const box = document.getElementById('ghr-batch-box');
  const sum = document.getElementById('ghr-batch-summary');
  const tbody = document.getElementById('ghr-batch-tbody');
  if (!box || !tbody) return;
  if (!LAST_GH_RUNNER_BATCH.length) {
    box.style.display = 'none';
    return;
  }
  if (sum) sum.textContent = batch.summary_message || `Prepared ${LAST_GH_RUNNER_BATCH.length} runner(s)`;
  tbody.innerHTML = LAST_GH_RUNNER_BATCH.map((item, idx) => `
    <tr>
      <td><b>${esc(item.runner_name)}</b><br><small>${(item.labels || []).map(esc).join(', ')}</small></td>
      <td>${item.dispatched_task_id ? `<span class="badge b-ok">Dispatched</span> <code>${esc(item.dispatched_task_id)}</code>` : '<span class="badge b-info">Ready (.ipynb / Cell)</span>'}</td>
      <td>
        <button type="button" class="sec" onclick="downloadBatchItemNotebook(${idx})">⬇ .ipynb</button>
        <button type="button" class="sec" onclick="copyBatchItemCell(${idx})">📋 Copy Cell</button>
      </td>
    </tr>`).join('');
  box.style.display = 'block';
}

async function launchGhRunnerOnColab() {
  try {
    const payload = readGhRunnerPayload();
    if (!payload.repo_full_name) {
      toast('Pick a template or enter owner/repo / org first');
      return;
    }
    const count = Math.max(1, Math.min(16, Number((document.getElementById('ghr-count') || {}).value || 1) || 1));
    if (count > 1) {
      payload.count = count;
      const res = await postJson('/github-runners/launch-batch', payload);
      const batch = res.batch || {};
      renderGhRunnerBatchList(batch);
      if (batch.launched && batch.launched[0]) LAST_GH_RUNNER_BUNDLE = batch.launched[0].bundle || null;
      toast(batch.summary_message || `Launched ${count} runners`);
      await refreshAll();
      return;
    }
    const res = await postJson('/github-runners/launch', payload);
    const launch = res.launch || {};
    LAST_GH_RUNNER_BUNDLE = launch.bundle || null;
    renderGhRunnerBatchList({ launched: launch.bundle ? [launch] : [], summary_message: launch.status_message });
    const out = document.getElementById('ghr-output');
    if (out) {
      out.style.display = 'block';
      out.textContent = `${launch.status_message || 'Runner ready'}\n\n# Add to .github/workflows/*.yml:\n${(launch.bundle && launch.bundle.workflow_yaml_example) || ''}`;
    }
    toast(launch.status_message || 'GitHub runner launched');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function launchMultiRepoGhRunners() {
  try {
    const bulkEl = document.getElementById('ghr-multi-text');
    const bulkText = (bulkEl ? bulkEl.value : '').trim();
    if (!bulkText) {
      toast('Paste at least one "owner/repo = TOKEN" or "./config.sh --url ... --token ..." line');
      return;
    }
    const base = readGhRunnerPayload();
    const res = await postJson('/github-runners/launch-multi', {
      bulk_text: bulkText,
      labels: base.labels,
      gpu: base.gpu,
      account_id: base.account_id,
      github_secret_name: base.github_secret_name,
      ephemeral: base.ephemeral,
      auto_provision: base.auto_provision
    });
    const batch = res.batch || {};
    renderGhRunnerBatchList(batch);
    if (bulkEl && bulkEl.value.trim() === bulkText) bulkEl.value = '';
    toast(batch.summary_message || `Prepared ${batch.count || 0} multi-repo runner(s)`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function downloadGhRunnerNotebook() {
  try {
    const payload = readGhRunnerPayload();
    if (!payload.repo_full_name) {
      toast('Pick a template or enter owner/repo / org first');
      return;
    }
    const res = await postJson('/github-runners/generate', payload);
    const b = res.bundle;
    LAST_GH_RUNNER_BUNDLE = b;
    const blob = new Blob([JSON.stringify(b.notebook, null, 2)], { type: 'application/x-ipynb+json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `GitHub_Runner_${b.runner_name}.ipynb`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast(payload.registration_token ? `Downloaded ready-to-run GitHub_Runner_${b.runner_name}.ipynb` : `Downloaded GitHub_Runner_${b.runner_name}.ipynb`);
  } catch (e) { toast('Error: ' + e.message); }
}

async function copyGhRunnerColabCell() {
  try {
    const payload = readGhRunnerPayload();
    if (!payload.repo_full_name) {
      toast('Pick a template or enter owner/repo / org first');
      return;
    }
    const res = await postJson('/github-runners/generate', payload);
    LAST_GH_RUNNER_BUNDLE = res.bundle;
    await copyTextWithToast(
      res.bundle.colab_cell_snippet,
      payload.registration_token ? 'Copied ready-to-run Colab cell (token embedded)' : 'Copied Colab runner cell snippet',
      Boolean(payload.registration_token)
    );
  } catch (e) { toast('Error: ' + e.message); }
}

async function listGhRepoRunners() {
  try {
    const payload = readGhRunnerPayload();
    if (!payload.repo_full_name) {
      toast('Enter owner/repo or org first');
      return;
    }
    const res = await postJson('/github-runners/list', payload);
    const tbody = document.getElementById('ghr-runners-tbody');
    if (!tbody) return;
    const runners = res.runners || [];
    tbody.innerHTML = runners.map(r => `
      <tr>
        <td><b>${esc(r.name)}</b> <small>(#${esc(r.id)})</small></td>
        <td><span class="badge ${badgeClass(r.status)}">${esc(r.status)}</span>${r.busy ? ' <span class="badge b-warn">busy</span>' : ''}</td>
        <td>${(r.labels || []).map(l => `<span class="badge b-muted">${esc(l)}</span>`).join(' ')}</td>
      </tr>`).join('') || '<tr><td colspan="3">No self-hosted runners registered on this target yet.</td></tr>';
    toast(`Found ${runners.length} GitHub self-hosted runner(s)`);
  } catch (e) { toast('Error: ' + e.message); }
}

restoreGhRunnerTemplateLocal();
"#;
