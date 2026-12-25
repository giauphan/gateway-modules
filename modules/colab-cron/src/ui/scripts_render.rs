//! Embedded Zero-CDN Dashboard JavaScript Table Renderers (XSS-Hardened).

pub const DASHBOARD_RENDER_JS: &str = r#"
window.addEventListener('message', (ev) => {
  if (ev.origin !== window.location.origin) return;
  if (ev.data && ev.data.type === 'colab_oauth_done') {
    if (PENDING_OAUTH_FLOW_MODE === 'popup') {
      clearPendingOAuthUi('');
    }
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
    switchColabTab('logs');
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
  if (['online','succeeded','completed'].includes(s)) return 'b-ok';
  if (['busy','running','dispatched','queued','draining','pending'].includes(s)) return 'b-info';
  if (['cooldown','partially_failed'].includes(s)) return 'b-warn';
  if (['failed','offline','cancelled'].includes(s)) return 'b-err';
  return 'b-muted';
}

function syncOAuthConfigInputs(cfgRes) {
  if (!cfgRes) return;
  const cfg = cfgRes.config || cfgRes;
  const cidEl = document.getElementById('oauth-cid');
  const csecEl = document.getElementById('oauth-csec');
  const oauthReady = Boolean(cfgRes.oauth_ready) || Boolean(cfg.oauth_client_id && String(cfg.oauth_client_id).trim());
  const oauthSource = cfgRes.oauth_source || (cfg.oauth_client_id ? 'custom' : 'none');
  OAUTH_CONFIGURED = oauthReady;
  if (cidEl && document.activeElement !== cidEl && !cidEl.dataset.dirty) {
    cidEl.value = cfg.oauth_client_id || '';
  }
  if (csecEl) {
    csecEl.placeholder = cfg.has_oauth_client_secret
      ? 'OAuth Client Secret (stored — leave blank to keep)'
      : 'OAuth Client Secret (optional)';
  }
  const badge = document.getElementById('oauth-status-badge');
  if (badge) {
    if (oauthSource === 'colab_cli') {
      badge.textContent = '✓ Ready (colab-cli OAuth)';
      badge.className = 'badge b-ok';
    } else if (oauthReady) {
      badge.textContent = '✓ Ready (Custom OAuth)';
      badge.className = 'badge b-ok';
    } else {
      badge.textContent = 'Quick Token Mode';
      badge.className = 'badge b-info';
    }
  }
  const setupDetails = document.getElementById('oauth-setup-details');
  if (setupDetails && !setupDetails.dataset.userToggled) {
    setupDetails.open = !oauthReady;
  }
  if (!ACCOUNT_MODE_USER_SELECTED) {
    switchAccountLoginMode(oauthReady ? 'oauth' : 'token', false);
  }
  syncOAuthRedirectUri();
}

function syncTaskPipelineOptions(pipelines) {
  const sel = document.getElementById('task-pipeline');
  if (!sel || document.activeElement === sel) return;
  const current = sel.value;
  const opts = ['<option value="">(Ad-hoc Shell / Python Command)</option>'];
  for (const p of (pipelines || [])) {
    opts.push(`<option value="${esc(p.id)}">Pipeline: ${esc(p.id)} (${esc(p.name)})</option>`);
  }
  sel.innerHTML = opts.join('');
  sel.value = current;
}

function renderTasksTable(tasks) {
  const list = tasks || [];
  const cntEl = document.getElementById('tab-tasks-count');
  if (cntEl) cntEl.textContent = String(list.length);
  const tbody = document.getElementById('tasks-tbody');
  if (!tbody) return;
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="7">No Colab tasks in mod_colab_cron__task yet.</td></tr>';
    return;
  }
  tbody.innerHTML = list.map(t => {
    const outRaw = (t.status === 'failed' ? (t.error_message || t.result_text) : (t.result_text || t.error_message)) || '-';
    const outShort = outRaw.length > 80 ? outRaw.slice(0, 80) + '...' : outRaw;
    const canCancel = t.status === 'pending' || t.status === 'running';
    return `<tr>
      <td><code>${esc(t.id)}</code><br><b>${esc(t.title)}</b></td>
      <td>${t.pipeline_id ? `<span class="badge b-info">${esc(t.pipeline_id)}</span> ` : ''}<code>${esc(t.command.length > 60 ? t.command.slice(0, 60) + '...' : t.command)}</code></td>
      <td><span class="badge b-muted">${esc(t.required_gpu || 'ANY')}</span></td>
      <td><span class="badge ${badgeClass(t.status)}">${esc(t.status)}</span></td>
      <td><small>Run: <code>${esc(t.run_id || '-')}</code><br>Worker: <code>${esc(t.worker_id || '-')}</code></small></td>
      <td>${esc(outShort)}</td>
      <td>
        <button class="ok" onclick="runColabTask('${escJs(t.id)}')">Run</button>
        <button class="sec" onclick="inspectColabTask('${escJs(t.id)}')">View</button>
        ${canCancel ? `<button class="sec" onclick="cancelColabTask('${escJs(t.id)}')">Cancel</button>` : ''}
        <button class="danger" onclick="deleteColabTask('${escJs(t.id)}')">Del</button>
      </td>
    </tr>`;
  }).join('');
}

async function refreshAll() {
  try {
    const stFilter = (document.getElementById('task-status-filter') || {}).value || '';
    const tasksPath = stFilter ? (`/tasks?limit=40&status=${encodeURIComponent(stFilter)}`) : '/tasks?limit=40';
    const [cfgRes, mRes, tRes, wRes, pRes, cRes, rRes, sRes, aRes, gRes, gtRes] = await Promise.all([
      getJson('/config'), getJson('/metrics'), getJson(tasksPath), getJson('/workers/list'),
      getJson('/pipelines/list'), getJson('/cron/list'), getJson('/runs/list?limit=15'),
      getJson('/secrets/list'), getJson('/accounts/list'), getJson('/github-links/list'),
      getJson('/github-runners/targets?live=1')
    ]);
    const authBanner = document.getElementById('auth-banner');
    if (authBanner) authBanner.style.display = 'none';
    syncOAuthConfigInputs(cfgRes);
    syncTaskPipelineOptions(pRes.pipelines);
    renderTasksTable(tRes.tasks);

    const m = mRes.metrics;
    document.getElementById('kpi-tasks').textContent = `${m.running_tasks || 0} run / ${m.completed_tasks || 0} ok / ${m.total_tasks || 0}`;
    document.getElementById('kpi-workers').textContent = `${m.online_workers + m.busy_workers}/${m.total_workers}`;
    document.getElementById('kpi-slots').textContent = `${m.used_slots}/${m.total_slots}`;
    document.getElementById('kpi-cron').textContent = `${m.enabled_cron_jobs}/${m.total_cron_jobs}`;
    document.getElementById('kpi-runs').textContent = `${m.active_runs} active / ${m.succeeded_runs} ok`;
    document.getElementById('kpi-failovers').textContent = `${m.total_failovers}`;

    document.getElementById('workers-tbody').innerHTML = wRes.workers.map(w => `
      <tr>
        <td><b>${esc(w.id)}</b><br><small>${esc(w.account_label)}</small></td>
        <td><span class="badge b-info">${esc(w.gpu_type)}</span><br><small>${(w.labels || []).map(esc).join(', ')}</small></td>
        <td>${esc(w.transport_mode)}</td>
        <td><span class="badge ${badgeClass(w.status)}">${esc(w.status)}</span></td>
        <td>${esc(w.active_jobs)}/${esc(w.max_concurrent_jobs)}</td>
        <td><button class="danger" onclick="removeWorker('${escJs(w.id)}')">Remove</button></td>
      </tr>`).join('') || '<tr><td colspan="6">No Colab workers registered yet.</td></tr>';

    document.getElementById('pipelines-tbody').innerHTML = pRes.pipelines.map(p => `
      <tr>
        <td><b>${esc(p.id)}</b><br><small>${esc(p.name)}</small></td>
        <td>${esc(p.default_branch)}</td>
        <td>${esc((p.jobs || []).length)} jobs</td>
        <td>
          <button class="ok" onclick="triggerPipeline('${escJs(p.id)}')">Trigger</button>
          <button class="danger" onclick="deletePipeline('${escJs(p.id)}')">Del</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="4">No pipelines configured.</td></tr>';

    document.getElementById('cron-tbody').innerHTML = cRes.cron_jobs.map(c => `
      <tr>
        <td><b>${esc(c.id)}</b><br><small>${esc(c.pipeline_id)}</small></td>
        <td><code>${esc(c.schedule)}</code><br><small>${esc(c.overlap_policy)}</small></td>
        <td>${esc(new Date(c.next_run_at * 1000).toISOString())}</td>
        <td>${esc(c.run_count)} runs / ${esc(c.failure_count)} fail</td>
        <td>
          <button class="sec" onclick="toggleCron('${escJs(c.id)}', ${!c.enabled})">${c.enabled ? 'Pause' : 'Enable'}</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="5">No cronjobs configured.</td></tr>';

    document.getElementById('runs-tbody').innerHTML = rRes.runs.map(r => `
      <tr>
        <td><code>${esc(r.id)}</code><br><small>${esc(r.pipeline_id)} (${esc(r.branch)})</small></td>
        <td><span class="badge ${badgeClass(r.status)}">${esc(r.status)}</span></td>
        <td>${(r.job_executions || []).map(j => {
          const arts = (j.artifacts || []).length ? ` [${(j.artifacts || []).map(ar => esc(ar.name)).join(', ')}]` : '';
          return `${esc(j.job_id)}:${esc(j.status)}${arts}`;
        }).join(', ')}</td>
        <td>
          <button class="sec" onclick="viewRunLogs('${escJs(r.id)}')">Logs</button>
          <button class="danger" onclick="cancelRun('${escJs(r.id)}')">Cancel</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="4">No runs yet.</td></tr>';

    document.getElementById('secrets-list').textContent = sRes.secrets.map(s => `${s.name} (len=${s.value_length})`).join(', ') || '(none)';

    LAST_ACCOUNTS = aRes.accounts || [];
    const nowSecs = Math.floor(Date.now() / 1000);
    syncGhRunnerAccountOptions(LAST_ACCOUNTS);
    if (typeof renderSavedGhRunnerTargets === 'function') {
      renderSavedGhRunnerTargets((gtRes && gtRes.targets) || []);
    }
    document.getElementById('accounts-tbody').innerHTML = LAST_ACCOUNTS.map(a => {
      const inCooldown = a.cooldown_until && Number(a.cooldown_until) > nowSecs;
      const cdRem = inCooldown ? Math.max(1, Math.ceil((Number(a.cooldown_until) - nowSecs) / 60)) : 0;
      return `
      <tr>
        <td><b>${esc(a.id)}</b>${a.has_access_token ? ' <span class="badge b-ok">Token</span>' : ''}${inCooldown ? ` <span class="badge b-warn">⏳ Cooldown ${cdRem}m</span>` : ''}<br><small>${esc(a.email || a.colab_profile)}</small></td>
        <td>${esc(a.auth_mode)} · <span class="badge b-info">${esc(a.preferred_gpu)}</span></td>
        <td>${esc(a.subscription_tier)} (${a.session_policy ? `${esc(a.session_policy.active_sessions)}/${esc(a.session_policy.max_sessions)} sess` : `${esc((a.active_runtime_names || []).length)} rt`})${a.session_policy?.high_ram ? ' · <span class="badge b-warn">High-RAM</span>' : ''}${a.session_policy?.background_execution_enabled ? ' · <span class="badge b-ok">BgExec</span>' : ''}${a.compute_units != null ? ` · <small>${esc(a.compute_units)}u</small>` : ''}${(a.active_runtime_names || []).length ? '<br><small>' + a.active_runtime_names.map(esc).join(', ') + '</small>' : ''}</td>
        <td>
          <button class="sec" onclick="editColabAccount('${escJs(a.id)}')">Edit</button>
          <button class="sec" onclick="verifyAccount('${escJs(a.id)}')">Verify</button>
          <button class="ok" onclick="provisionRuntime('${escJs(a.id)}')">Provision</button>
          <button class="sec" onclick="copyAccountToken('${escJs(a.id)}')">Copy Token</button>
          <button class="sec" onclick="copyCliLoginCmd('${escJs(a.id)}')">CLI Login</button>
          ${a.has_refresh_token ? `<button class="sec" onclick="refreshAccountToken('${escJs(a.id)}')">Refresh</button>` : ''}
          <button class="danger" onclick="deleteAccount('${escJs(a.id)}')">Del</button>
        </td>
      </tr>`;
    }).join('') || '<tr><td colspan="4">No Google Colab accounts yet — paste a token or click Login with Google above.</td></tr>';

    document.getElementById('gh-links-tbody').innerHTML = gRes.github_links.map(g => `
      <tr>
        <td><b>${esc(g.id)}</b><br><small>${esc(g.repo_full_name)}</small></td>
        <td>${esc(g.pipeline_id)} (${esc(g.branch_filter)})</td>
        <td>${(g.colab_account_ids || []).map(esc).join(', ')}${g.auto_provision_runtime ? ' · <span class="badge b-ok">auto</span>' : ''}</td>
        <td><button class="danger" onclick="deleteGithubLink('${escJs(g.id)}')">Del</button></td>
      </tr>`).join('') || '<tr><td colspan="4">No GitHub repo links configured.</td></tr>';
  } catch (e) {
    if (e && e.status === 401) {
      const authBanner = document.getElementById('auth-banner');
      if (authBanner) authBanner.style.display = 'block';
    }
    console.error(e);
  }
}

(() => {
  const tokEl = document.getElementById('admin-api-token');
  if (tokEl) {
    try { tokEl.value = sessionStorage.getItem('colab_cron_admin_token') || ''; } catch (_) {}
  }
  const setupSummary = document.querySelector('#oauth-setup-details > summary');
  if (setupSummary) {
    setupSummary.addEventListener('click', () => {
      const d = document.getElementById('oauth-setup-details');
      if (d) d.dataset.userToggled = '1';
    });
  }
})();
syncOAuthRedirectUri();
updateQuickCliCmd();
switchColabTab(typeof INITIAL_TAB === 'string' ? INITIAL_TAB : 'all');
loadPreset('rust_ci');
previewBootstrap();
refreshAll();
setInterval(refreshAll, 8000);
"#;
