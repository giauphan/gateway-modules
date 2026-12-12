//! Embedded Zero-CDN Dashboard JavaScript: 1-Click GitHub Actions Self-Hosted Runner Helpers.

pub const DASHBOARD_GH_RUNNER_JS: &str = r#"
let LAST_GH_RUNNER_BUNDLE = null;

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
  return {
    repo_full_name: (document.getElementById('ghr-repo').value || '').trim(),
    runner_name: (document.getElementById('ghr-name').value || '').trim(),
    labels: (document.getElementById('ghr-labels').value || 'self-hosted,linux,colab').trim(),
    account_id: (document.getElementById('ghr-account').value || '').trim() || null,
    gpu: (document.getElementById('ghr-gpu').value || 'T4'),
    github_secret_name: (document.getElementById('ghr-secret-name').value || 'GITHUB_TOKEN').trim(),
    ephemeral: Boolean((document.getElementById('ghr-ephemeral') || {}).checked),
    auto_provision: Boolean((document.getElementById('ghr-autoprov') || {}).checked)
  };
}

async function saveGhRunnerPatQuick() {
  try {
    const name = (document.getElementById('ghr-secret-name').value || 'GITHUB_TOKEN').trim();
    const valEl = document.getElementById('ghr-pat-val');
    const val = (valEl ? valEl.value : '').trim();
    if (!val) {
      toast('Paste a GitHub PAT (repo / administration scope) first');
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
      toast('Enter owner/repo first (e.g. giauphan/gateway-modules)');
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
      toast('Enter owner/repo first');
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
    toast(`Downloaded GitHub_Runner_${b.runner_name}.ipynb`);
  } catch (e) { toast('Error: ' + e.message); }
}

async function copyGhRunnerColabCell() {
  try {
    const payload = readGhRunnerPayload();
    if (!payload.repo_full_name) {
      toast('Enter owner/repo first');
      return;
    }
    const res = await postJson('/github-runners/generate', payload);
    LAST_GH_RUNNER_BUNDLE = res.bundle;
    await copyTextWithToast(res.bundle.colab_cell_snippet, 'Copied Colab runner cell snippet');
  } catch (e) { toast('Error: ' + e.message); }
}

async function listGhRepoRunners() {
  try {
    const payload = readGhRunnerPayload();
    if (!payload.repo_full_name) {
      toast('Enter owner/repo first');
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
      </tr>`).join('') || '<tr><td colspan="3">No self-hosted runners registered on this repo yet.</td></tr>';
    toast(`Found ${runners.length} GitHub self-hosted runner(s)`);
  } catch (e) { toast('Error: ' + e.message); }
}
"#;
