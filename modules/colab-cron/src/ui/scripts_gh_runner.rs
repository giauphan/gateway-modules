//! Embedded Zero-CDN Dashboard JavaScript: 1-Click GitHub Actions Self-Hosted Runner Helpers.

pub const DASHBOARD_GH_RUNNER_JS: &str = r#"
let LAST_GH_RUNNER_BUNDLE = null;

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
      name: (document.getElementById('ghr-name') || {}).value || ''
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
  const opts = ['<option value="">(Any / No Auto-Provision)</option>'];
  for (const a of (accounts || [])) {
    const label = a.email ? `${a.id} (${a.email})` : a.id;
    opts.push(`<option value="${esc(a.id)}">${esc(label)}</option>`);
  }
  sel.innerHTML = opts.join('');
  if (current) {
    sel.value = current;
  } else if (accounts && accounts.length === 1) {
    sel.value = accounts[0].id;
  }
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

async function launchGhRunnerOnColab() {
  try {
    const payload = readGhRunnerPayload();
    if (!payload.repo_full_name) {
      toast('Pick a template or enter owner/repo / org first');
      return;
    }
    const res = await postJson('/github-runners/launch', payload);
    const launch = res.launch || {};
    LAST_GH_RUNNER_BUNDLE = launch.bundle || null;
    const out = document.getElementById('ghr-output');
    if (out) {
      out.style.display = 'block';
      out.textContent = `${launch.status_message || 'Runner ready'}\n\n# Add to .github/workflows/*.yml:\n${(launch.bundle && launch.bundle.workflow_yaml_example) || ''}`;
    }
    toast(launch.status_message || 'GitHub runner launched');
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
