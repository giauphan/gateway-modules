//! Bulk proxy management, editing, range-check, and multi-select delete client scripts.

pub const BULK_ACTIONS_JS: &str = r#"
function renderGroupTestBanner(banner, data, summary) {
  if (!banner) return;
  const r = data.result;
  const partial = data.healthy_count > 0 && data.healthy_count < data.group_size;
  banner.style.display = 'block';
  banner.style.background = !r.ok
    ? 'rgba(248,81,73,0.12)'
    : (partial ? 'rgba(210,153,34,0.12)' : 'rgba(63,185,80,0.12)');
  banner.style.color = !r.ok ? '#f85149' : (partial ? '#d29922' : '#3fb950');
  banner.textContent = '';

  const head = document.createElement('div');
  head.style.cssText = 'font-weight:600;margin-bottom:8px;';
  head.textContent = summary;
  banner.appendChild(head);

  const tbl = document.createElement('table');
  tbl.style.cssText = 'width:100%;font-size:12px;border-collapse:collapse;color:#c9d1d9;';
  const thead = document.createElement('thead');
  thead.innerHTML = '<tr><th style="text-align:left;padding:3px 8px;">Host:Port</th><th style="text-align:left;padding:3px 8px;">Status</th><th style="text-align:left;padding:3px 8px;">Exit IP</th><th style="text-align:left;padding:3px 8px;">Latency</th><th style="text-align:left;padding:3px 8px;">Detail</th></tr>';
  tbl.appendChild(thead);
  const tbody = document.createElement('tbody');
  (data.group_results || []).forEach((item) => {
    const row = document.createElement('tr');
    const cHost = document.createElement('td');
    cHost.style.cssText = 'padding:3px 8px;font-family:monospace;';
    cHost.textContent = item.host + ':' + item.port;
    const cStat = document.createElement('td');
    cStat.style.cssText = 'padding:3px 8px;color:' + (item.ok ? '#3fb950' : '#f85149') + ';';
    cStat.textContent = item.ok
      ? ('✅ ' + (item.http_status ? ('HTTP ' + item.http_status) : 'OK'))
      : ('❌ ' + (item.http_status ? ('HTTP ' + item.http_status) : 'Failed'));
    const cIp = document.createElement('td');
    cIp.style.cssText = 'padding:3px 8px;font-family:monospace;';
    cIp.textContent = item.exit_ip || '-';
    const cLat = document.createElement('td');
    cLat.style.padding = '3px 8px';
    cLat.textContent = String(item.latency_ms || 0) + ' ms';
    const cErr = document.createElement('td');
    cErr.style.cssText = 'padding:3px 8px;color:#8b949e;word-break:break-word;';
    cErr.textContent = item.error || '';
    row.appendChild(cHost); row.appendChild(cStat); row.appendChild(cIp); row.appendChild(cLat); row.appendChild(cErr);
    tbody.appendChild(row);
  });
  tbl.appendChild(tbody);
  banner.appendChild(tbl);
}

function getSelectedProxyIds() {
  return Array.from(document.querySelectorAll('.proxy-select-chk:checked'))
    .map((el) => (el.value || '').trim())
    .filter((id) => id.length > 0);
}

function updateSelectedProxiesBar() {
  const checkboxes = Array.from(document.querySelectorAll('.proxy-select-chk'));
  const selectedIds = getSelectedProxyIds();
  const count = selectedIds.length;
  const countEl = document.getElementById('selectedProxyCount');
  const editCountEl = document.getElementById('selectedProxyEditCount');
  const btn = document.getElementById('deleteSelectedProxiesBtn');
  const editBtn = document.getElementById('batchEditSelectedProxiesBtn');
  const selectAll = document.getElementById('selectAllProxies');
  if (countEl) countEl.textContent = String(count);
  if (editCountEl) editCountEl.textContent = String(count);
  if (btn) {
    btn.disabled = count === 0;
    btn.style.display = count > 0 ? 'inline-block' : 'none';
  }
  if (editBtn) {
    editBtn.disabled = count === 0;
    editBtn.style.display = count > 0 ? 'inline-block' : 'none';
  }
  if (selectAll) {
    selectAll.checked = checkboxes.length > 0 && count === checkboxes.length;
    selectAll.indeterminate = count > 0 && count < checkboxes.length;
  }
  syncCountryGroupCheckboxes();
}

function syncCountryGroupCheckboxes() {
  document.querySelectorAll('.country-group-chk').forEach((chk) => {
    const ccKey = chk.dataset.countryGroup || '-';
    const rowChks = Array.from(document.querySelectorAll('#proxies tbody tr[data-proxy-row]'))
      .filter((tr) => tr.dataset.filterMatch === '1' && ((tr.dataset.country || '-').trim() || '-') === ccKey)
      .map((tr) => tr.querySelector('.proxy-select-chk'))
      .filter(Boolean);
    const checkedCount = rowChks.filter((c) => c.checked).length;
    chk.checked = rowChks.length > 0 && checkedCount === rowChks.length;
    chk.indeterminate = checkedCount > 0 && checkedCount < rowChks.length;
  });
}

function toggleCountryGroupSelection(ccKey, checked) {
  document.querySelectorAll('#proxies tbody tr[data-proxy-row]').forEach((tr) => {
    if (tr.dataset.filterMatch !== '1') return;
    const rawCc = (tr.dataset.country || '-').trim() || '-';
    if (rawCc !== ccKey) return;
    const chk = tr.querySelector('.proxy-select-chk');
    if (chk) chk.checked = !!checked;
  });
  updateSelectedProxiesBar();
}

function toggleAllProxies(checked) {
  document.querySelectorAll('.proxy-select-chk').forEach((chk) => {
    chk.checked = !!checked;
  });
  updateSelectedProxiesBar();
}

async function removeSelectedProxies() {
  const ids = getSelectedProxyIds();
  if (ids.length === 0) {
    showToast('Select at least one proxy row first', true);
    return;
  }
  if (!confirm('Remove ' + ids.length + ' selected proxy record(s) from pool?')) return;
  const btn = document.getElementById('deleteSelectedProxiesBtn');
  const prevText = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Deleting...'; }
  try {
    const data = await postJson('/proxies/remove', { ids });
    if (data.status === 'ok') {
      const removedCount = data.removed_count !== undefined ? data.removed_count : ids.length;
      showToast('Removed ' + removedCount + ' proxy record(s)', false);
      setTimeout(() => location.reload(), 350);
    } else {
      showToast('Failed to remove selected proxies: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = prevText; }
  }
}

function openBatchEditProxyModal() {
  const ids = getSelectedProxyIds();
  if (ids.length === 0) {
    showToast('Select at least one proxy row first', true);
    return;
  }
  const modal = document.getElementById('batchEditProxyModal');
  if (!modal) return;
  document.getElementById('batchEditCountLabel').textContent = String(ids.length);
  document.getElementById('batchEditProxyProtocol').value = '';
  document.getElementById('batchEditProxyPort').value = '';
  document.getElementById('batchEditProxyPassword').value = '';
  document.getElementById('batchEditProxyAccount').value = '';
  document.getElementById('batchEditProxyCountry').value = '';
  document.getElementById('batchEditProxyPool').value = '';
  document.getElementById('batchEditProxyTags').value = '';
  document.getElementById('batchEditProxyWeight').value = '';
  document.getElementById('batchEditPerRecordLines').value = '';
  document.getElementById('batchEditProxyEnabled').value = '';
  document.getElementById('batchEditProxyResetHealth').checked = false;
  modal.style.display = 'block';
  modal.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function closeBatchEditProxyModal() {
  const modal = document.getElementById('batchEditProxyModal');
  if (modal) modal.style.display = 'none';
}

async function submitBatchEditProxies() {
  const ids = getSelectedProxyIds();
  const perRecordRaw = (document.getElementById('batchEditPerRecordLines').value || '').trim();
  const shared = {};
  const protocol = document.getElementById('batchEditProxyProtocol').value;
  const portVal = document.getElementById('batchEditProxyPort').value.trim();
  const password = document.getElementById('batchEditProxyPassword').value;
  const account = document.getElementById('batchEditProxyAccount').value.trim();
  const country = document.getElementById('batchEditProxyCountry').value.trim();
  const poolName = document.getElementById('batchEditProxyPool').value.trim();
  const tagsRaw = document.getElementById('batchEditProxyTags').value.trim();
  const weightVal = document.getElementById('batchEditProxyWeight').value.trim();
  const enabledVal = document.getElementById('batchEditProxyEnabled').value;
  const resetHealth = document.getElementById('batchEditProxyResetHealth').checked;
  if (protocol) shared.protocol = protocol;
  if (portVal) shared.port = Number(portVal);
  if (password) shared.password = password;
  if (account) shared.account = account;
  if (country) shared.country = country;
  if (poolName) shared.pool_name = poolName;
  if (tagsRaw) shared.tags = tagsRaw.split(',').map((t) => t.trim()).filter(Boolean);
  if (weightVal) shared.weight = Number(weightVal);
  if (enabledVal === 'true') shared.enabled = true;
  else if (enabledVal === 'false') shared.enabled = false;
  if (resetHealth) shared.reset_health = true;

  let payload;
  if (perRecordRaw) {
    const updates = [];
    for (const rawLine of perRecordRaw.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const parts = line.split('|');
      if (parts.length < 2) {
        showToast('Invalid per-record line (expected id|password or id|account|password): ' + line, true);
        return;
      }
      const entry = Object.assign({}, shared, { id: parts[0].trim() });
      if (parts.length === 2) {
        entry.password = parts[1].trim();
      } else {
        if (parts[1].trim()) entry.account = parts[1].trim();
        if (parts[2].trim()) entry.password = parts[2].trim();
      }
      updates.push(entry);
    }
    if (updates.length === 0) {
      showToast('Enter at least one valid per-record line', true);
      return;
    }
    payload = { updates };
  } else {
    if (ids.length === 0) {
      showToast('Select at least one proxy row first', true);
      return;
    }
    if (Object.keys(shared).length === 0) {
      showToast('Enter at least one field (e.g. Password) to update', true);
      return;
    }
    payload = Object.assign({ ids }, shared);
  }
  const data = await postJson('/proxies/batch-update', payload);
  if (data.status === 'ok') {
    showToast('Updated ' + (data.updated_count || ids.length) + ' proxy record(s)', false);
    closeBatchEditProxyModal();
    setTimeout(() => location.reload(), 350);
  } else {
    showToast('Batch update failed: ' + (data.error || JSON.stringify(data)), true);
  }
}

function openEditProxyModal(btn) {
  const modal = document.getElementById('editProxyModal');
  if (!modal || !btn) return;
  const ds = btn.dataset || {};
  document.getElementById('editProxyId').value = ds.proxyId || '';
  document.getElementById('editProxyTargetLabel').textContent = ds.proxyId || '';
  document.getElementById('editProxyName').value = ds.name || '';
  syncQuickSelect('editProxyPoolSelect', 'editProxyPool', ds.pool || '');
  document.getElementById('editProxyProtocol').value = ds.protocol || 'http';
  document.getElementById('editProxyHost').value = ds.host || '';
  document.getElementById('editProxyPort').value = ds.port || '';
  document.getElementById('editProxyAccount').value = ds.account || '';
  document.getElementById('editProxyPassword').value = '';
  document.getElementById('editProxyCountry').value = ds.country || '';
  syncQuickSelect('editProxyTagSelect', 'editProxyTags', ds.tags || '');
  document.getElementById('editProxyEnabled').checked = ds.enabled !== 'false';
  document.getElementById('editProxyResetHealth').checked = false;
  const stickyChk = document.getElementById('editProxyStickyEnabled');
  const stickyTtl = document.getElementById('editProxyStickyTtl');
  if (stickyChk) stickyChk.checked = ds.stickyEnabled === 'true';
  syncQuickSelect('editProxyStickyTemplateSelect', 'editProxyStickyTemplate', ds.stickyTemplate || '');
  if (stickyTtl) stickyTtl.value = ds.stickyTtl || '300';
  modal.style.display = 'block';
  modal.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function closeEditProxyModal() {
  const modal = document.getElementById('editProxyModal');
  if (modal) modal.style.display = 'none';
}

async function submitEditProxy() {
  const id = (document.getElementById('editProxyId')?.value || '').trim();
  const host = (document.getElementById('editProxyHost')?.value || '').trim();
  const portRaw = (document.getElementById('editProxyPort')?.value || '').trim();
  const port = Number(portRaw);
  if (!id) { showToast('Missing proxy ID', true); return; }
  if (!host) { showToast('Server address cannot be empty', true); return; }
  if (!portRaw || !Number.isInteger(port) || port < 1 || port > 65535) {
    showToast('Please enter a valid port (1-65535)', true);
    return;
  }
  const stickyEnabled = !!document.getElementById('editProxyStickyEnabled')?.checked;
  const stickyTemplate = (document.getElementById('editProxyStickyTemplate')?.value || '').trim();
  const stickyTtlRaw = parseInt((document.getElementById('editProxyStickyTtl')?.value || '300').trim(), 10);
  const stickyTtl = (Number.isInteger(stickyTtlRaw) && stickyTtlRaw >= 60) ? stickyTtlRaw : 300;
  const sticky_session = (stickyEnabled || stickyTemplate)
    ? { enabled: true, ttl_secs: stickyTtl, username_template: stickyTemplate || null }
    : null;
  const payload = {
    id,
    name: (document.getElementById('editProxyName')?.value || '').trim() || undefined,
    pool_name: (document.getElementById('editProxyPool')?.value || '').trim(),
    protocol: (document.getElementById('editProxyProtocol')?.value || 'http').trim(),
    server_address: host,
    port,
    account: (document.getElementById('editProxyAccount')?.value || '').trim(),
    country: (document.getElementById('editProxyCountry')?.value || '').trim(),
    tags: (document.getElementById('editProxyTags')?.value || '').trim(),
    sticky_session,
    enabled: !!document.getElementById('editProxyEnabled')?.checked,
    reset_health: !!document.getElementById('editProxyResetHealth')?.checked
  };
  const newPassword = document.getElementById('editProxyPassword')?.value || '';
  if (newPassword) payload.password = newPassword;
  try {
    const data = await postJson('/proxies/update', payload);
    if (data.status === 'ok') {
      showToast('Proxy updated: ' + (data.id || id), false);
      setTimeout(() => location.reload(), 400);
    } else {
      showToast('Update failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

function onStickyTemplateSelectChange(selectId, inputId) {
  onQuickSelectChange(selectId, inputId);
  const sel = document.getElementById(selectId);
  const chkId = selectId.startsWith('edit') ? 'editProxyStickyEnabled' : 'proxyStickyEnabled';
  const chk = document.getElementById(chkId);
  if (sel && chk && sel.value) {
    chk.checked = true;
  }
}

function readAddStickySessionConfig() {
  const enabled = !!document.getElementById('proxyStickyEnabled')?.checked;
  const tmpl = (document.getElementById('proxyStickyTemplate')?.value || '').trim();
  if (!enabled && !tmpl) return undefined;
  const ttlRaw = parseInt((document.getElementById('proxyStickyTtl')?.value || '300').trim(), 10);
  const ttl_secs = (Number.isInteger(ttlRaw) && ttlRaw >= 60) ? ttlRaw : 300;
  return { enabled: true, ttl_secs, username_template: tmpl || null };
}

function buildStructuredProxyPayload(forceGroupMode) {
  const protocol = (document.getElementById('singleProtocol')?.value || 'http').trim();
  const server_address = (document.getElementById('singleServer')?.value || '').trim();
  const portRaw = (document.getElementById('singlePort')?.value || '').trim();
  const account = (document.getElementById('singleAccount')?.value || '').trim();
  const password = document.getElementById('singlePassword')?.value || '';

  if (!server_address) { showToast('Please enter the Server address or range', true); return null; }
  const hasEmbeddedPort = /:\d{1,5}(?:[/?#]|$)/.test(server_address);
  let port;
  if (portRaw) {
    port = Number(portRaw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      showToast('Please enter a valid port value (1-65535)', true);
      return null;
    }
  } else if (!hasEmbeddedPort) {
    showToast('Please enter a valid port value (1-65535) or include :port in Server address', true);
    return null;
  }
  if (password && !account) { showToast('Please enter your account', true); return null; }

  let country = document.getElementById('countryCode')?.value.trim() || undefined;
  const appendCc = document.getElementById('appendCc')?.checked;
  if (country && appendCc && !country.toLowerCase().startsWith('-cc-') && !country.toLowerCase().startsWith('_cc_')) {
    country = '-cc-' + country.toLowerCase();
  }
  const tag = document.getElementById('proxyTag')?.value.trim() || undefined;
  const pool_name = document.getElementById('proxyPoolName')?.value.trim() || undefined;
  const tags = tag ? [tag] : undefined;
  const group_proxy = forceGroupMode !== undefined
    ? !!forceGroupMode
    : !!document.getElementById('groupProxyChk')?.checked;
  const round_robin = !!document.getElementById('autoRoundRobinChk')?.checked;
  const sticky_session = readAddStickySessionConfig();

  const payload = { protocol, server_address, country, pool_name, tags, group_proxy, round_robin };
  if (sticky_session) payload.sticky_session = sticky_session;
  if (port !== undefined) payload.port = port;
  if (account) payload.account = account;
  if (password) payload.password = password;
  return payload;
}

function renderRangeCheckResults(container, data) {
  container.style.display = 'block';
  container.textContent = '';
  const summary = document.createElement('div');
  summary.style.cssText = 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;flex-wrap:wrap;gap:8px;';
  const titleSpan = document.createElement('strong');
  titleSpan.textContent = 'Range Check: ' + data.healthy_count + ' / ' + data.total_expanded + ' healthy' + (data.added_count > 0 ? (' · Added ' + data.added_count + ' (' + (data.strategy || 'round_robin') + ')') : '');
  titleSpan.style.color = data.healthy_count > 0 ? '#3fb950' : '#f85149';
  summary.appendChild(titleSpan);
  container.appendChild(summary);

  const tbl = document.createElement('table');
  tbl.style.cssText = 'width:100%;font-size:12px;border-collapse:collapse;';
  const thead = document.createElement('thead');
  thead.innerHTML = '<tr><th style="text-align:left;padding:4px 8px;">Host:Port</th><th style="text-align:left;padding:4px 8px;">Mode</th><th style="text-align:left;padding:4px 8px;">Status</th><th style="text-align:left;padding:4px 8px;">Exit / Resolved IP</th><th style="text-align:left;padding:4px 8px;">Latency</th></tr>';
  tbl.appendChild(thead);
  const tbody = document.createElement('tbody');
  (data.results || []).forEach((r) => {
    const tr = document.createElement('tr');
    const cHost = document.createElement('td');
    cHost.style.cssText = 'padding:4px 8px;font-family:monospace;';
    cHost.textContent = r.host + ':' + r.port + (r.country ? (' (' + r.country + ')') : '');
    const cMode = document.createElement('td');
    cMode.style.padding = '4px 8px';
    cMode.textContent = r.check_mode || '';
    const cStatus = document.createElement('td');
    cStatus.style.padding = '4px 8px';
    cStatus.style.color = r.ok ? '#3fb950' : '#f85149';
    cStatus.textContent = r.ok ? ('✅ OK' + (r.http_status ? (' (' + r.http_status + ')') : '')) : ('❌ ' + (r.error || 'Failed'));
    const cIp = document.createElement('td');
    cIp.style.cssText = 'padding:4px 8px;font-family:monospace;';
    cIp.textContent = r.exit_ip || r.resolved_ip || '-';
    const cLat = document.createElement('td');
    cLat.style.padding = '4px 8px';
    cLat.textContent = String(r.latency_ms || 0) + ' ms';
    tr.appendChild(cHost); tr.appendChild(cMode); tr.appendChild(cStatus); tr.appendChild(cIp); tr.appendChild(cLat);
    tbody.appendChild(tr);
  });
  tbl.appendChild(tbody);
  container.appendChild(tbl);
}

async function checkProxyRange(btn, addHealthy) {
  const payload = buildStructuredProxyPayload();
  if (!payload) return;
  if (addHealthy) payload.add_healthy = true;
  const box = document.getElementById('rangeCheckResults');
  const prevText = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = addHealthy ? 'Checking & Adding...' : 'Checking...'; }
  try {
    const data = await postJson('/proxies/range-check', payload);
    if (data.status === 'ok') {
      if (box) renderRangeCheckResults(box, data);
      const msg = data.added_count > 0
        ? (data.group_proxy
            ? ('Checked ' + data.healthy_count + '/' + data.total_expanded + ' healthy · Added Group Proxy (' + data.group_size + ' IPs, ' + (data.strategy || 'round_robin') + ')')
            : ('Checked ' + data.healthy_count + '/' + data.total_expanded + ' healthy · Added ' + data.added_count + ' (' + (data.strategy || 'round_robin') + ')'))
        : ('Range check: ' + data.healthy_count + '/' + data.total_expanded + ' healthy');
      showToast(msg, data.healthy_count === 0);
      if (data.added_count > 0) setTimeout(() => location.reload(), 900);
    } else {
      showToast('Range check failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Range check error: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = prevText; }
  }
}

async function submitStructuredProxy() {
  const payload = buildStructuredProxyPayload();
  if (!payload) return;
  try {
    const data = await postJson('/proxies/add', payload);
    if (data.status === 'ok') {
      const msg = data.group_proxy
        ? ('Group Proxy registered (' + data.group_size + ' IPs' + (payload.round_robin ? ', round_robin' : '') + ')')
        : (data.expanded_range
            ? ('Expanded & added ' + data.added_count + ' proxies' + (payload.round_robin ? ' (round_robin)' : ''))
            : ('Proxy registered: ' + (data.id || payload.server_address)));
      showToast(msg, false);
      setTimeout(() => location.reload(), 450);
    } else {
      showToast('Error adding proxy: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function submitMultiProxy() {
  const raw = document.getElementById('proxyLines').value.trim();
  if (!raw) { showToast('Please enter at least one proxy URL', true); return; }
  const lines = raw.split('\n').map(l => l.trim()).filter(l => l.length > 0);
  let country = document.getElementById('countryCode').value.trim() || undefined;
  const appendCc = document.getElementById('appendCc').checked;
  if (country && appendCc && !country.toLowerCase().startsWith('-cc-') && !country.toLowerCase().startsWith('_cc_')) {
    country = '-cc-' + country.toLowerCase();
  }
  const tag = document.getElementById('proxyTag').value.trim() || undefined;
  const pool_name = document.getElementById('proxyPoolName').value.trim() || undefined;
  const tags = tag ? [tag] : undefined;

  const group_proxy = !!document.getElementById('groupProxyChk')?.checked;
  const round_robin = !!document.getElementById('autoRoundRobinChk')?.checked;
  const sticky_session = readAddStickySessionConfig();
  const proxies = lines.map(url => ({ url, country, tags, pool_name, group_proxy, sticky_session }));
  try {
    const data = await postJson('/proxies/add', { proxies, group_proxy, round_robin });
    if (data.status === 'ok' && data.added_count > 0) {
      const warn = (data.errors && data.errors.length) ? (' (' + data.errors.length + ' failed: ' + data.errors[0] + ')') : '';
      showToast('Added ' + data.added_count + ' proxies to pool!' + warn, false);
      setTimeout(() => location.reload(), 500);
    } else if (data.status === 'ok') {
      const errMsg = (data.errors && data.errors.length) ? data.errors.join('; ') : 'No valid proxies could be added';
      showToast('Error adding proxies: ' + errMsg, true);
    } else {
      showToast('Error adding proxies: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

function toggleGroupByCountry(btn) {
  window.__groupByCountry = !window.__groupByCountry;
  const el = btn || document.getElementById('groupByCountryBtn');
  if (el) el.classList.toggle('active', window.__groupByCountry);
  filterProxies();
}

function toggleCountryGroupCollapse(ccKey) {
  window.__collapsedCountries[ccKey] = !window.__collapsedCountries[ccKey];
  filterProxies();
}

function applyCountryFilterToModule(cc) {
  if (!cc || cc === '-') return;
  window.__mpPinnedId = null;
  const ccEl = document.getElementById('mpFilterCountry');
  if (ccEl) ccEl.value = cc;
  if (typeof updateModuleProxyPreview === 'function') updateModuleProxyPreview();
  document.getElementById('module-proxy')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  showToast('Module Proxy filtered to country ' + cc, false);
}

async function testCountryGroup(ccKey, ids, btn) {
  const uniqueIds = Array.from(new Set((ids || []).filter((id) => typeof id === 'string' && id.trim().length > 0)));
  if (uniqueIds.length === 0) {
    showToast('No testable proxies in this country group', true);
    return;
  }
  const target_url = (document.getElementById('testTargetUrl')?.value || '').trim();
  const banner = document.getElementById('proxyTestResult');
  const labelText = ccKey === '-' ? 'Unspecified' : ccKey;
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Testing ' + labelText + '...'; }
  let healthy = 0;
  let failed = 0;
  try {
    const chunkSize = 6;
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const batch = uniqueIds.slice(i, i + chunkSize);
      const results = await Promise.all(batch.map(async (id) => {
        const payload = target_url ? { id, target_url } : { id };
        try {
          const data = await postJson('/proxies/test', payload);
          return !!(data && data.result && data.result.ok);
        } catch (_) {
          return false;
        }
      }));
      results.forEach((ok) => { if (ok) healthy += 1; else failed += 1; });
    }
    const msg = 'Country ' + labelText + ' Probe: ' + healthy + ' / ' + uniqueIds.length + ' proxies healthy';
    if (banner) {
      banner.style.display = 'block';
      banner.style.background = healthy > 0 ? 'rgba(63,185,80,0.12)' : 'rgba(248,81,73,0.12)';
      banner.style.color = healthy > 0 ? '#3fb950' : '#f85149';
      banner.textContent = msg;
    }
    showToast(msg, healthy === 0 && failed > 0);
    setTimeout(() => location.reload(), 900);
  } catch (err) {
    showToast('Country probe failed: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig || '🧪 Test Group'; }
  }
}

function renderCountryGrouping(tbody, rows) {
  tbody.querySelectorAll('tr.country-group-row').forEach((el) => el.remove());
  rows.forEach((tr, idx) => {
    if (tr.dataset.origIdx === undefined) tr.dataset.origIdx = String(idx);
  });
  if (!window.__groupByCountry) {
    rows
      .slice()
      .sort((a, b) => Number(a.dataset.origIdx || 0) - Number(b.dataset.origIdx || 0))
      .forEach((tr) => tbody.appendChild(tr));
    return;
  }

  const groups = new Map();
  rows.forEach((tr) => {
    if (tr.dataset.filterMatch !== '1') {
      tr.style.display = 'none';
      return;
    }
    const rawCc = (tr.dataset.country || '-').trim() || '-';
    if (!groups.has(rawCc)) groups.set(rawCc, []);
    groups.get(rawCc).push(tr);
  });

  const sortedKeys = Array.from(groups.keys()).sort((a, b) => {
    if (a === '-') return 1;
    if (b === '-') return -1;
    return a.localeCompare(b);
  });

  sortedKeys.forEach((ccKey) => {
    const items = groups.get(ccKey) || [];
    const healthyCount = items.filter((r) => r.dataset.status === 'healthy').length;
    const collapsed = !!window.__collapsedCountries[ccKey];
    const groupIds = items
      .map((r) => r.querySelector('.proxy-select-chk')?.value || '')
      .filter((id) => id.length > 0);

    const headerRow = document.createElement('tr');
    headerRow.className = 'country-group-row';
    headerRow.dataset.countryGroup = ccKey;
    const td = document.createElement('td');
    td.colSpan = 11;
    td.style.cssText = 'background:var(--surface-2);padding:7px 12px;border-bottom:1px solid var(--border);';

    const wrap = document.createElement('div');
    wrap.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;';

    const leftGroup = document.createElement('div');
    leftGroup.style.cssText = 'display:flex;align-items:center;gap:10px;';

    const grpChk = document.createElement('input');
    grpChk.type = 'checkbox';
    grpChk.className = 'country-group-chk';
    grpChk.dataset.countryGroup = ccKey;
    grpChk.title = 'Select all proxies in ' + (ccKey === '-' ? 'Unspecified' : ccKey);
    grpChk.onclick = (ev) => ev.stopPropagation();
    grpChk.onchange = () => toggleCountryGroupSelection(ccKey, grpChk.checked);
    leftGroup.appendChild(grpChk);

    const left = document.createElement('button');
    left.type = 'button';
    left.style.cssText = 'background:transparent;border:0;color:var(--title);font-weight:600;font-size:13px;cursor:pointer;padding:0;display:flex;align-items:center;gap:8px;';
    left.onclick = () => toggleCountryGroupCollapse(ccKey);
    const labelText = ccKey === '-' ? 'Unspecified Country' : ccKey;
    left.textContent = (collapsed ? '▸ ' : '▾ ') + '🌍 ' + labelText + ' (' + items.length + ' ' + (items.length === 1 ? 'proxy' : 'proxies') + ' · ' + healthyCount + ' healthy)';
    leftGroup.appendChild(left);
    wrap.appendChild(leftGroup);

    const actions = document.createElement('div');
    actions.style.cssText = 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;';

    const testBtn = document.createElement('button');
    testBtn.type = 'button';
    testBtn.className = 'btn btn-secondary btn-sm';
    testBtn.textContent = '🧪 Test Group';
    testBtn.onclick = (ev) => {
      ev.stopPropagation();
      testCountryGroup(ccKey, groupIds, testBtn);
    };
    actions.appendChild(testBtn);

    if (ccKey !== '-') {
      const useBtn = document.createElement('button');
      useBtn.type = 'button';
      useBtn.className = 'btn btn-secondary btn-sm';
      useBtn.textContent = 'Use ' + ccKey + ' in Module Proxy';
      useBtn.onclick = (ev) => {
        ev.stopPropagation();
        applyCountryFilterToModule(ccKey);
      };
      actions.appendChild(useBtn);
    }

    wrap.appendChild(actions);
    td.appendChild(wrap);
    headerRow.appendChild(td);
    tbody.appendChild(headerRow);

    items.forEach((tr) => {
      tr.style.display = collapsed ? 'none' : '';
      tbody.appendChild(tr);
    });
  });

  rows.filter((tr) => tr.dataset.filterMatch !== '1').forEach((tr) => tbody.appendChild(tr));
  syncCountryGroupCheckboxes();
}
"#;
