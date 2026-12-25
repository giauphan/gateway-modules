//! Embedded Zero-CDN Dashboard JavaScript: 1-Click GitHub Actions Self-Hosted Runner Helpers.

pub const DASHBOARD_GH_RUNNER_JS: &str = r#"
let LAST_GH_RUNNER_BUNDLE = null;
let LAST_GH_RUNNER_BATCH = [];
let LAST_SAVED_GH_TARGETS = [];
let GHR_NAME_MANUALLY_EDITED = false;
let GHR_LABELS_MANUALLY_EDITED = false;

let ACTIVE_GH_RUNNER_TEMPLATE = '';
const GH_RUNNER_TEMPLATES = {
  org_cpu: { label: '⚡ Org CPU', repo: 'giauphan-kingking', gpu: 'CPU', labels: 'self-hosted,linux,colab,cpu', name: 'colab-cpu-worker' },
  rust_cpu: { label: '🦀 Rust CI (CPU)', repo: '', gpu: 'CPU', labels: 'self-hosted,linux,colab,rust', name: 'colab-rust-ci' },
  android_cpu: { label: '📱 Android (CPU)', repo: 'giauphan-kingking', gpu: 'CPU', labels: 'self-hosted,linux,colab,android', name: 'colab-android-ci' },
  gpu_t4: { label: '🎮 GPU ML (T4)', repo: '', gpu: 'T4', labels: 'self-hosted,linux,colab,gpu,t4', name: 'colab-gpu-t4' }
};

function findSavedGhTargetByRepo(repo) {
  const needle = String(repo || '').trim().toLowerCase();
  if (!needle) return null;
  return LAST_SAVED_GH_TARGETS.find(x => String(x.repo_full_name || '').trim().toLowerCase() === needle) || null;
}

function targetHasLiveOrTrackedRunners(t) {
  if (!t) return false;
  const booting = t.live_counts ? Number(t.live_counts.booting || 0) : 0;
  return (Number(t.last_online_count || 0) > 0) || (booting > 0) || (Object.keys(t.slot_accounts || {}).length > 0);
}

function detectMatchingGhRunnerTemplate() {
  const gpu = ((document.getElementById('ghr-gpu') || {}).value || 'CPU').trim();
  const labels = ((document.getElementById('ghr-labels') || {}).value || '').trim();
  const name = ((document.getElementById('ghr-name') || {}).value || '').trim();
  const repo = ((document.getElementById('ghr-repo') || {}).value || '').trim();
  for (const [k, t] of Object.entries(GH_RUNNER_TEMPLATES)) {
    if (t.gpu === gpu && t.labels === labels && t.name === name) {
      if (!t.repo || !repo || t.repo === repo) return k;
    }
  }
  return '';
}

function toggleGhRunnerOptionsDrawer() {
  const det = document.getElementById('ghr-options-details');
  if (!det) return;
  det.open = !det.open;
  if (det.open) {
    const nameEl = document.getElementById('ghr-name');
    if (nameEl) nameEl.focus();
  }
}

function syncGhRunnerTemplateHighlight(explicitKey) {
  const matched = explicitKey !== undefined ? explicitKey : detectMatchingGhRunnerTemplate();
  ACTIVE_GH_RUNNER_TEMPLATE = matched || '';
  for (const k of Object.keys(GH_RUNNER_TEMPLATES)) {
    const btn = document.getElementById('ghr-tmpl-' + k);
    if (btn) {
      const isAct = k === ACTIVE_GH_RUNNER_TEMPLATE;
      btn.classList.toggle('active', isAct);
      btn.setAttribute('aria-pressed', isAct ? 'true' : 'false');
    }
  }
  const previewEl = document.getElementById('ghr-template-preview');
  if (!previewEl) return;
  const gpu = ((document.getElementById('ghr-gpu') || {}).value || 'CPU').trim();
  const labels = ((document.getElementById('ghr-labels') || {}).value || 'self-hosted,linux,colab,cpu').trim();
  const name = ((document.getElementById('ghr-name') || {}).value || '').trim();
  const count = Number((document.getElementById('ghr-count') || {}).value || 2) || 2;
  const t = GH_RUNNER_TEMPLATES[ACTIVE_GH_RUNNER_TEMPLATE];
  if (!t && !name) {
    previewEl.classList.remove('visible');
    previewEl.innerHTML = '';
    return;
  }
  const titleBadge = t
    ? `<span class="badge b-info">Selected: ${esc(t.label)}</span>`
    : `<span class="badge b-muted">Custom Runner Preset</span>`;
  const runnerTag = name ? `Runner <code>${esc(name)}</code> · ` : '';
  const repoHint = (t && !t.repo && !((document.getElementById('ghr-repo') || {}).value || '').trim())
    ? ` · <span style="color:#fbbf24;">Enter owner/repo below</span>`
    : '';
  previewEl.innerHTML = `<span>${titleBadge} ${runnerTag}GPU <code>${esc(gpu)}</code> (x${esc(count)}) · Labels <code>${esc(labels)}</code>${repoHint}</span><button type="button" class="sec" style="padding:3px 8px;font-size:11px;" onclick="toggleGhRunnerOptionsDrawer()">⚙ Runner Options</button>`;
  previewEl.classList.add('visible');
}

function onGhRunnerNameManualInput() {
  GHR_NAME_MANUALLY_EDITED = true;
  saveGhRunnerTemplateLocal(true);
}

function onGhRunnerLabelsManualInput() {
  GHR_LABELS_MANUALLY_EDITED = true;
  saveGhRunnerTemplateLocal(true);
}

function syncFormWithExistingSavedTarget(repoVal) {
  const existing = findSavedGhTargetByRepo(repoVal);
  if (!existing) return;
  if (!GHR_NAME_MANUALLY_EDITED && existing.runner_name && document.getElementById('ghr-name')) {
    document.getElementById('ghr-name').value = existing.runner_name;
  }
  if (!GHR_LABELS_MANUALLY_EDITED && (existing.labels || []).length && document.getElementById('ghr-labels')) {
    document.getElementById('ghr-labels').value = existing.labels.join(',');
  }
}

function onGhRunnerRepoManualInput() {
  const repoEl = document.getElementById('ghr-repo');
  if (repoEl) {
    repoEl.dataset.fromTemplate = '0';
    syncFormWithExistingSavedTarget(repoEl.value);
  }
  saveGhRunnerTemplateLocal(true);
}

function applyGhRunnerTemplate(key) {
  const t = GH_RUNNER_TEMPLATES[key];
  if (!t) return;
  GHR_NAME_MANUALLY_EDITED = false;
  GHR_LABELS_MANUALLY_EDITED = false;
  const repoEl = document.getElementById('ghr-repo');
  const gpuEl = document.getElementById('ghr-gpu');
  const labelsEl = document.getElementById('ghr-labels');
  const nameEl = document.getElementById('ghr-name');
  if (repoEl) {
    if (t.repo) {
      repoEl.value = t.repo;
      repoEl.dataset.fromTemplate = '1';
      repoEl.placeholder = 'GitHub Repo (owner/repo) or Org (e.g. giauphan-kingking)';
    } else {
      if (repoEl.dataset.fromTemplate === '1') {
        repoEl.value = '';
      }
      repoEl.dataset.fromTemplate = '0';
      repoEl.placeholder = 'Enter owner/repo (e.g. giauphan/gateway-modules) or Org';
    }
  }
  const activeRepo = repoEl ? repoEl.value : '';
  const existing = findSavedGhTargetByRepo(activeRepo);
  if (gpuEl) gpuEl.value = t.gpu;
  if (labelsEl) labelsEl.value = (existing && targetHasLiveOrTrackedRunners(existing) && (existing.labels || []).length) ? existing.labels.join(',') : t.labels;
  if (nameEl) nameEl.value = (existing && targetHasLiveOrTrackedRunners(existing) && existing.runner_name) ? existing.runner_name : t.name;
  syncGhRunnerTemplateHighlight(key);
  saveGhRunnerTemplateLocal(false);
  toast(`Selected template: ${t.label} (${nameEl ? nameEl.value : t.name} · ${t.gpu})`);
}

function saveGhRunnerTemplateLocal(recomputeMatch) {
  if (recomputeMatch !== false) {
    syncGhRunnerTemplateHighlight();
  }
  try {
    const repoEl = document.getElementById('ghr-repo') || {};
    const data = {
      templateKey: ACTIVE_GH_RUNNER_TEMPLATE || '',
      repoFromTemplate: repoEl.dataset && repoEl.dataset.fromTemplate === '1',
      repo: repoEl.value || '',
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
    const repoEl = document.getElementById('ghr-repo');
    if (repoEl) {
      if (data.repo) repoEl.value = data.repo;
      repoEl.dataset.fromTemplate = data.repoFromTemplate ? '1' : '0';
    }
    if (data.gpu && document.getElementById('ghr-gpu')) document.getElementById('ghr-gpu').value = data.gpu;
    if (data.labels && document.getElementById('ghr-labels')) document.getElementById('ghr-labels').value = data.labels;
    if (data.name && document.getElementById('ghr-name')) document.getElementById('ghr-name').value = data.name;
    if (data.count && document.getElementById('ghr-count')) document.getElementById('ghr-count').value = String(data.count);
    const multiRaw = localStorage.getItem('colab_cron_ghr_multi_text');
    if (multiRaw && document.getElementById('ghr-multi-text')) document.getElementById('ghr-multi-text').value = multiRaw;
    const restoredKey = (data.templateKey && GH_RUNNER_TEMPLATES[data.templateKey])
      ? data.templateKey
      : detectMatchingGhRunnerTemplate();
    syncGhRunnerTemplateHighlight(restoredKey);
  } catch (_) {}
}

function saveMultiRepoTextLocal() {
  try {
    const val = (document.getElementById('ghr-multi-text') || {}).value || '';
    localStorage.setItem('colab_cron_ghr_multi_text', val);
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
    const count = Math.max(1, Math.min(32, Number((document.getElementById('ghr-count') || {}).value || 1) || 1));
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

function formatSavedTargetLiveBadge(t) {
  const online = Number(t.last_online_count || 0);
  const lc = t.live_counts;
  if (!lc) {
    return t.last_online_count != null ? ` · <small>${esc(online)}/${esc(t.count)} online</small>` : '';
  }
  const booting = Number(lc.booting || 0);
  const detail = `${esc(lc.active || 0)} active, ${esc(lc.idle || 0)} idle, ${esc(lc.offline || 0)} offline${booting > 0 ? `, ${esc(booting)} booting` : ''}`;
  if (online === 0 && booting > 0) {
    return ` · <span class="badge b-info">⏳ ${esc(booting)}/${esc(t.count)} booting</span> <small>(${detail})</small>`;
  }
  if (online > 0 && booting > 0) {
    const cls = (online + booting) >= t.count ? 'b-info' : 'b-warn';
    return ` · <span class="badge ${cls}">${esc(online)}/${esc(t.count)} live · +${esc(booting)} booting</span> <small>(${detail})</small>`;
  }
  return ` · <span class="badge ${online >= t.count ? 'b-ok' : 'b-warn'}">${esc(online)}/${esc(t.count)} live</span> <small>(${detail})</small>`;
}

function renderSavedGhRunnerTargets(targets) {
  LAST_SAVED_GH_TARGETS = targets || [];
  const repoEl = document.getElementById('ghr-repo');
  if (repoEl && repoEl.value) {
    syncFormWithExistingSavedTarget(repoEl.value);
    syncGhRunnerTemplateHighlight();
  }
  const tbody = document.getElementById('ghr-saved-tbody');
  if (!tbody) return;
  tbody.innerHTML = LAST_SAVED_GH_TARGETS.map(t => {
    const liveInfo = formatSavedTargetLiveBadge(t);
    const slotEntries = Object.entries(t.slot_accounts || {});
    let accountsInfo = '';
    if (slotEntries.length) {
      const byAcct = new Map();
      for (const [slotName, acctId] of slotEntries) {
        const m = String(slotName).match(/-(\d+)$/);
        const tag = m ? `#${m[1]}` : slotName;
        if (!byAcct.has(acctId)) byAcct.set(acctId, []);
        byAcct.get(acctId).push(tag);
      }
      const parts = Array.from(byAcct.entries()).map(([acctId, tags]) => `<code>${esc(acctId)}</code> (${esc(tags.join(', '))})`);
      accountsInfo = `<br><small>Accounts: ${parts.join(', ')}</small>`;
    } else if (t.account_id) {
      accountsInfo = `<br><small>Accounts: <code>${esc(t.account_id)}</code></small>`;
    }
    return `
    <tr>
      <td><b>${esc(t.repo_full_name)}</b>${t.keep_alive ? ' <span class="badge b-ok">♻ 24/7</span>' : ''}${t.has_registration_token ? ' <span class="badge b-info">Token</span>' : ' <span class="badge b-muted">PAT</span>'}<br><small>${esc(t.runner_name)}${t.last_heal_message ? ` · ${esc(t.last_heal_message)}` : ''}</small></td>
      <td><b>x${esc(t.count)}</b> · <span class="badge b-info">${esc(t.gpu)}</span>${liveInfo}${accountsInfo}</td>
      <td>
        <button class="ok" onclick="launchSavedGhTarget('${escJs(t.id)}')">🚀 Launch</button>
        <button class="sec" onclick="toggleSavedGhKeepAlive('${escJs(t.id)}', ${!t.keep_alive})">${t.keep_alive ? '⏸ Stop 24/7' : '♻ 24/7'}</button>
        <button class="sec" onclick="loadSavedGhTarget('${escJs(t.id)}')">✏ Load</button>
        <button class="danger" onclick="deleteSavedGhTarget('${escJs(t.id)}')">Del</button>
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="3">No saved targets yet — click 💾 Save Target or 💾 Save List to DB.</td></tr>';
}

async function toggleSavedGhKeepAlive(id, enable) {
  try {
    const res = await postJson('/github-runners/targets/toggle-keepalive', { id, keep_alive: Boolean(enable) });
    toast(`${res.target.repo_full_name}: 24/7 Watchdog ${res.target.keep_alive ? 'ENABLED' : 'PAUSED'}`);
    await refreshAll();
    if (res.target && res.target.keep_alive) {
      postJson('/github-runners/targets/heal', { force: false }).then(() => refreshAll()).catch(() => {});
    }
  } catch (e) { toast('Error: ' + e.message); }
}

async function healSavedGhTargetsNow() {
  try {
    toast('Auto-cleaning expired sessions & replenishing missing Colab runners...');
    const res = await postJson('/github-runners/targets/heal', { force: true });
    const r = res.report || {};
    const cleanedColab = (r.orphans_reclaimed || 0) + (r.offline_named_reclaimed || 0);
    toast(`Cleaned ${cleanedColab} Colab / ${r.github_offline_removed || 0} GitHub offline · Checked ${r.checked_targets || 0} target(s), auto-healed ${r.healed_runners || 0} runner(s)`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function cleanColabSessionsNow() {
  try {
    toast('Scanning all Colab accounts & cleaning trash/expired sessions...');
    const res = await postJson('/github-runners/sessions/cleanup', { prune_offline_named: true });
    const r = res.report || {};
    toast(`Scanned ${r.accounts_scanned || 0} account(s): cleaned ${r.orphans_reclaimed || 0} Colab orphan(s), ${r.offline_named_reclaimed || 0} offline Colab session(s), ${r.github_offline_removed || 0} offline GitHub runner(s)`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function saveGhRunnerTarget() {
  try {
    const payload = readGhRunnerPayload();
    if (!payload.repo_full_name) {
      toast('Enter owner/repo or org first');
      return;
    }
    payload.count = Math.max(1, Math.min(32, Number((document.getElementById('ghr-count') || {}).value || 1) || 1));
    const existing = findSavedGhTargetByRepo(payload.repo_full_name);
    if (existing && targetHasLiveOrTrackedRunners(existing)) {
      if (GHR_NAME_MANUALLY_EDITED && payload.runner_name && payload.runner_name !== existing.runner_name) {
        payload.allow_runner_rename = true;
      } else {
        payload.runner_name = existing.runner_name;
        payload.allow_runner_rename = false;
        if (document.getElementById('ghr-name')) document.getElementById('ghr-name').value = existing.runner_name;
      }
      if (!GHR_LABELS_MANUALLY_EDITED && (existing.labels || []).length) {
        payload.labels = existing.labels.join(',');
        if (document.getElementById('ghr-labels')) document.getElementById('ghr-labels').value = payload.labels;
      }
    }
    const kaEl = document.getElementById('ghr-keepalive');
    if (kaEl && (!existing || kaEl.checked)) {
      payload.keep_alive = Boolean(kaEl.checked);
    }
    const res = await postJson('/github-runners/targets/upsert', payload);
    GHR_NAME_MANUALLY_EDITED = false;
    GHR_LABELS_MANUALLY_EDITED = false;
    saveGhRunnerTemplateLocal(true);
    toast(`Saved ${res.target.repo_full_name} (x${res.target.count} ${res.target.gpu} · ${res.target.runner_name}) to DB`);
    await refreshAll();
    if (res.target && res.target.keep_alive) {
      postJson('/github-runners/targets/heal', { force: false }).then(() => refreshAll()).catch(() => {});
    }
  } catch (e) { toast('Error: ' + e.message); }
}

async function saveMultiRepoGhTargets() {
  try {
    const bulk_text = ((document.getElementById('ghr-multi-text') || {}).value || '').trim();
    if (!bulk_text) {
      toast('Paste at least 1 line (owner/repo = TOKEN or ./config.sh ...) first');
      return;
    }
    const payload = readGhRunnerPayload();
    payload.bulk_text = bulk_text;
    const res = await postJson('/github-runners/targets/bulk-upsert', payload);
    toast(`Saved ${res.saved} repo/org target(s) to SQLite DB`);
    await refreshAll();
    if ((res.targets || []).some(t => t.keep_alive)) {
      postJson('/github-runners/targets/heal', { force: false }).then(() => refreshAll()).catch(() => {});
    }
  } catch (e) { toast('Error: ' + e.message); }
}

function loadSavedGhTarget(id) {
  const t = LAST_SAVED_GH_TARGETS.find(x => x.id === id);
  if (!t) return;
  GHR_NAME_MANUALLY_EDITED = false;
  GHR_LABELS_MANUALLY_EDITED = false;
  const repoEl = document.getElementById('ghr-repo');
  if (repoEl) {
    repoEl.value = t.repo_full_name || '';
    repoEl.dataset.fromTemplate = '0';
  }
  if (document.getElementById('ghr-name')) document.getElementById('ghr-name').value = t.runner_name || '';
  if (document.getElementById('ghr-gpu')) document.getElementById('ghr-gpu').value = t.gpu || 'CPU';
  if (document.getElementById('ghr-count')) document.getElementById('ghr-count').value = String(t.count || 1);
  if (document.getElementById('ghr-labels')) document.getElementById('ghr-labels').value = (t.labels || []).join(',');
  if (document.getElementById('ghr-account')) document.getElementById('ghr-account').value = t.account_id || '';
  if (document.getElementById('ghr-ephemeral')) document.getElementById('ghr-ephemeral').checked = Boolean(t.ephemeral);
  if (document.getElementById('ghr-keepalive')) document.getElementById('ghr-keepalive').checked = Boolean(t.keep_alive);
  saveGhRunnerTemplateLocal();
  toast(`Loaded ${t.repo_full_name} into form`);
}

async function launchSavedGhTarget(id) {
  try {
    const auto_provision = Boolean((document.getElementById('ghr-autoprov') || {}).checked);
    const regTok = ((document.getElementById('ghr-runner-token') || {}).value || '').trim();
    const payload = { id, auto_provision };
    if (regTok) payload.registration_token = regTok;
    const res = await postJson('/github-runners/targets/launch', payload);
    const launched = res.launched || [];
    renderGhRunnerBatchList({ launched, summary_message: res.message || `Launched ${res.count} runner(s)` });
    if (launched[0] && launched[0].bundle) LAST_GH_RUNNER_BUNDLE = launched[0].bundle;
    toast(res.message || `Launched ${res.count} runner(s)`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function launchAllSavedGhTargets() {
  try {
    const auto_provision = Boolean((document.getElementById('ghr-autoprov') || {}).checked);
    const res = await postJson('/github-runners/targets/launch-all', { auto_provision });
    const launched = res.launched || [];
    renderGhRunnerBatchList({ launched, summary_message: res.message || `Launched ${res.count} saved runner(s)` });
    if (launched[0] && launched[0].bundle) LAST_GH_RUNNER_BUNDLE = launched[0].bundle;
    toast(res.message || `Launched ${res.count} saved runner(s)`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function deleteSavedGhTarget(id) {
  try {
    await postJson('/github-runners/targets/delete', { id });
    toast(`Deleted saved target ${id}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

restoreGhRunnerTemplateLocal();
"#;
