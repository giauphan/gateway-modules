//! Client-side interactive JavaScript for the Proxy Guard dashboard.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

pub const DASHBOARD_JS: &str = r#"
function getApiEndpoint(subpath) {
  const p = window.location.pathname;
  if (p.includes('/custom/proxy-guard')) {
    return '/custom/proxy-guard' + subpath;
  }
  if (p.includes('/modules/proxy-guard')) {
    return '/modules/proxy-guard' + subpath;
  }
  return subpath;
}

function showToast(msg, isError) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.className = 'show ' + (isError ? 'err' : 'ok');
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => { el.className = ''; }, 3200);
}

function toggleActionMenu(ev) {
  ev.stopPropagation();
  const menu = document.getElementById('actionMenu');
  if (menu) menu.classList.toggle('open');
}

document.addEventListener('click', () => {
  const menu = document.getElementById('actionMenu');
  if (menu) menu.classList.remove('open');
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const menu = document.getElementById('actionMenu');
    if (menu) menu.classList.remove('open');
  }
});

async function postJson(subpath, payload) {
  const res = await fetch(getApiEndpoint(subpath), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || {})
  });
  return await res.json();
}

async function setStrategy(strategy) {
  try {
    const data = await postJson('/proxies/strategy', { strategy });
    if (data.status === 'ok') {
      showToast('Strategy switched to ' + strategy, false);
      setTimeout(() => location.reload(), 400);
    } else {
      showToast('Strategy error: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function setDefaultRoute(route) {
  try {
    const data = await postJson('/rules', { default_route: route });
    if (data.status === 'ok') {
      showToast('Default route set to ' + route, false);
      setTimeout(() => location.reload(), 400);
    } else {
      showToast('Route error: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function toggleCategory(field, enabled) {
  try {
    const payload = {};
    payload[field] = enabled;
    const data = await postJson('/rules', payload);
    if (data.status === 'ok') {
      showToast('Updated ' + field + ' = ' + enabled, false);
    } else {
      showToast('Failed to update rule: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function toggleHttpCache(enabled) {
  try {
    const data = await postJson('/rules', { cache: { enabled } });
    if (data.status === 'ok') {
      showToast('HTTP Cache (GET/HEAD) ' + (enabled ? 'enabled' : 'disabled'), false);
    } else {
      showToast('Failed to update HTTP cache: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function submitQuickRule() {
  const domain = document.getElementById('ruleDomain').value.trim();
  const mode = document.getElementById('ruleAction').value;
  const pool = document.getElementById('rulePool').value.trim();
  if (!domain) { showToast('Enter a domain (e.g. services.sheerid.com)', true); return; }

  const payload = {};
  if (mode === 'block') {
    payload.add_blocked_domains = [domain];
  } else if (mode === 'direct') {
    payload.add_direct_bypass_domains = [domain];
  } else if (mode === 'whitelist') {
    payload.add_whitelist_domains = [domain];
  } else if (mode === 'pool') {
    if (!pool) { showToast('Enter a target pool name (e.g. residential)', true); return; }
    payload.add_pool_routes = [{ domain, pool }];
  }

  try {
    const data = await postJson('/rules', payload);
    if (data.status === 'ok') {
      showToast('Rule saved for ' + domain, false);
      setTimeout(() => location.reload(), 450);
    } else {
      showToast('Rule error: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function resetMetrics() {
  if (!confirm('Reset all cumulative bandwidth & request metrics to zero?')) return;
  try {
    const data = await postJson('/metrics/reset', {});
    if (data.status === 'ok') {
      showToast('Metrics reset to zero', false);
      setTimeout(() => location.reload(), 400);
    } else {
      showToast('Reset failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function testProxy(id, btn) {
  const targetInput = document.getElementById('testTargetUrl');
  const target_url = targetInput ? targetInput.value.trim() : '';
  const banner = document.getElementById('proxyTestResult');
  const origLabel = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Testing...'; }
  try {
    const payload = {};
    if (id) payload.id = id;
    if (target_url) payload.target_url = target_url;
    const data = await postJson('/proxies/test', payload);
    const r = data.result;
    if (r) {
      const ipPart = r.exit_ip ? (' | Exit IP: ' + r.exit_ip) : '';
      const statusPart = r.http_status ? ('HTTP ' + r.http_status) : 'No HTTP status';
      const summary = (r.ok ? '✅ OK' : '❌ Failed') + ' [' + r.proxy_id + '] ' + statusPart + ' (' + r.latency_ms + 'ms)' + ipPart + (r.error ? (' — ' + r.error) : '');
      if (banner) {
        banner.style.display = 'block';
        banner.style.background = r.ok ? 'rgba(63,185,80,0.12)' : 'rgba(248,81,73,0.12)';
        banner.style.color = r.ok ? '#3fb950' : '#f85149';
        banner.textContent = summary;
      }
      const tr = btn ? btn.closest('tr') : null;
      if (tr) {
        const okEl = tr.querySelector('.success-count');
        const failEl = tr.querySelector('.fail-count');
        const statusTd = tr.cells && tr.cells[8];
        if (r.ok) {
          if (okEl) okEl.textContent = String((parseInt(okEl.textContent || '0', 10) || 0) + 1);
          if (failEl) failEl.textContent = '0';
          if (statusTd) statusTd.innerHTML = "<span class='badge ok'>Healthy</span>";
        } else {
          const prevFails = parseInt((failEl && failEl.textContent) || '0', 10) || 0;
          const nextFails = prevFails + (r.auth_error ? 3 : 1);
          if (failEl) failEl.textContent = String(nextFails);
          if (statusTd) {
            statusTd.textContent = '';
            const badge = document.createElement('span');
            badge.className = 'badge ' + (r.auth_error ? 'quarantine' : (nextFails >= 3 ? 'err' : 'warn'));
            badge.textContent = r.auth_error ? '407 Quarantined' : (nextFails >= 3 ? 'Failing' : 'Recovering');
            statusTd.appendChild(badge);
            if (r.error) {
              const errDiv = document.createElement('div');
              errDiv.style.cssText = 'margin-top:4px;max-width:260px;font-size:11px;color:#f85149;white-space:normal;word-break:break-word;line-height:1.3;';
              errDiv.textContent = r.error;
              statusTd.appendChild(errDiv);
            }
          }
        }
      }
      showToast(summary, !r.ok);
    } else {
      const errMsg = data.error || JSON.stringify(data);
      if (banner) {
        banner.style.display = 'block';
        banner.style.background = 'rgba(248,81,73,0.12)';
        banner.style.color = '#f85149';
        banner.textContent = '❌ Test error: ' + errMsg;
      }
      showToast('Test error: ' + errMsg, true);
    }
  } catch (err) {
    showToast('Test request failed: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = origLabel || 'Test'; }
  }
}

async function unquarantineProxy(id) {
  if (!id) return;
  try {
    const data = await postJson('/proxies/report', { id, success: true });
    if (data.status === 'ok') {
      showToast('Restored proxy health: ' + id, false);
      setTimeout(() => location.reload(), 400);
    } else {
      showToast('Restore failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function removeProxy(id) {
  if (!id || !confirm('Remove proxy ' + id + ' from pool?')) return;
  try {
    const data = await postJson('/proxies/remove', { id });
    if (data.status === 'ok') {
      location.reload();
    } else {
      showToast('Failed to remove proxy: ' + (data.error || 'Unknown error'), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

function openEditProxyModal(btn) {
  const modal = document.getElementById('editProxyModal');
  if (!modal || !btn) return;
  const ds = btn.dataset || {};
  document.getElementById('editProxyId').value = ds.proxyId || '';
  document.getElementById('editProxyTargetLabel').textContent = ds.proxyId || '';
  document.getElementById('editProxyName').value = ds.name || '';
  document.getElementById('editProxyPool').value = ds.pool || '';
  document.getElementById('editProxyProtocol').value = ds.protocol || 'http';
  document.getElementById('editProxyHost').value = ds.host || '';
  document.getElementById('editProxyPort').value = ds.port || '';
  document.getElementById('editProxyAccount').value = ds.account || '';
  document.getElementById('editProxyPassword').value = '';
  document.getElementById('editProxyCountry').value = ds.country || '';
  document.getElementById('editProxyTags').value = ds.tags || '';
  document.getElementById('editProxyEnabled').checked = ds.enabled !== 'false';
  document.getElementById('editProxyResetHealth').checked = false;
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

async function clearLogs() {
  if (!confirm('Clear recent intercepted request logs?')) return;
  try {
    const data = await postJson('/logs/clear', {});
    if (data.status === 'ok') {
      location.reload();
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function exportMetricsJson() {
  try {
    const res = await fetch(getApiEndpoint('/metrics'));
    const data = await res.json();
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'proxy-guard-metrics.json';
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported proxy-guard-metrics.json', false);
  } catch (err) {
    showToast('Export failed: ' + err, true);
  }
}

function buildStructuredProxyPayload(forceExpandRange) {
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
  const expand_range = forceExpandRange !== undefined
    ? !!forceExpandRange
    : !!document.getElementById('expandRangeChk')?.checked;
  const round_robin = !!document.getElementById('autoRoundRobinChk')?.checked;

  const payload = { protocol, server_address, country, pool_name, tags, expand_range, round_robin };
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
  const payload = buildStructuredProxyPayload(true);
  if (!payload) return;
  if (addHealthy) payload.add_healthy = true;
  const box = document.getElementById('rangeCheckResults');
  const prevText = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = addHealthy ? 'Checking & Adding...' : 'Checking...'; }
  try {
    const data = await postJson('/proxies/range-check', payload);
    if (data.status === 'ok') {
      if (box) renderRangeCheckResults(box, data);
      const msg = 'Range check: ' + data.healthy_count + '/' + data.total_expanded + ' healthy' + (data.added_count > 0 ? (', added ' + data.added_count + ' (round_robin)') : '');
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
      const msg = data.expanded_range
        ? ('Expanded & added ' + data.added_count + ' proxies' + (payload.round_robin ? ' (round_robin)' : ''))
        : ('Proxy registered: ' + (data.id || payload.server_address));
      showToast(msg, false);
      setTimeout(() => location.reload(), 450);
    } else {
      showToast('Error adding proxy: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

function encodeProxyUserinfo(s) {
  return String(s || '').replace(/:/g, '%3A');
}

function getModuleProxyState() {
  const host = (document.getElementById('mpServerHost')?.value || '127.0.0.1').trim();
  const portRaw = (document.getElementById('mpPort')?.value || '3128').trim();
  const portNum = parseInt(portRaw, 10);
  const port = (Number.isInteger(portNum) && portNum > 0 && portNum <= 65535) ? portNum : 3128;
  const pool = (document.getElementById('mpFilterPool')?.value || '').trim();
  const cc = (document.getElementById('mpFilterCountry')?.value || '').trim().toUpperCase();
  const sess = (document.getElementById('mpFilterSession')?.value || '').trim();
  const pass = document.getElementById('mpPassword')?.value || 'x';
  const account = window.__mpPinnedId
    ? ('id-' + window.__mpPinnedId)
    : ((pool || cc || sess) ? (pool + '~' + cc + '~' + sess) : 'auto');
  const url = 'http://' + encodeProxyUserinfo(account) + ':' + pass + '@' + host + ':' + port;
  const server = 'http://' + host + ':' + port;
  return { host, port, account, password: pass, url, server };
}

function renderToolSnippet(tool) {
  const s = getModuleProxyState();
  if (tool === 'playwright_ts') {
    return "const browser = await chromium.launch({\n  proxy: { server: '" + s.server + "', username: '" + s.account + "', password: '" + s.password + "' }\n});";
  }
  if (tool === 'playwright_py') {
    return 'browser = p.chromium.launch(\n  proxy={"server": "' + s.server + '", "username": "' + s.account + '", "password": "' + s.password + '"}\n)';
  }
  if (tool === 'puppeteer') {
    return "const browser = await puppeteer.launch({ args: ['--proxy-server=" + s.server + "'] });\nconst page = await browser.newPage();\nawait page.authenticate({ username: '" + s.account + "', password: '" + s.password + "' });";
  }
  if (tool === 'camoufox') {
    return 'with Camoufox(\n  proxy={"server": "' + s.server + '", "username": "' + s.account + '", "password": "' + s.password + '"},\n  firefox_user_prefs={"media.gmp-provider.enabled": False, "media.gmp-gmpopenh264.enabled": False, "app.update.auto": False}\n) as browser:\n  page = browser.new_page()';
  }
  if (tool === 'python_http') {
    return 'import httpx\nproxies = {"http://": "' + s.url + '", "https://": "' + s.url + '"}\nresp = httpx.get("https://api.ipify.org?format=json", proxies=proxies, timeout=15)';
  }
  if (tool === 'curl') {
    return 'export HTTP_PROXY="' + s.url + '"\nexport HTTPS_PROXY="' + s.url + '"\ncurl -x "' + s.url + '" https://api.ipify.org?format=json';
  }
  return 'Type: HTTP\nServer address: ' + s.host + '\nPort: ' + s.port + '\nAccount: ' + s.account + '\nPassword: ' + s.password;
}

function selectToolSetup(tool, copyNow) {
  window.__mpTool = tool || window.__mpTool || '4field';
  document.querySelectorAll('.tool-tab').forEach((btn) => {
    const isActive = btn.dataset.tool === window.__mpTool;
    btn.classList.toggle('active', isActive);
    btn.classList.toggle('btn-secondary', !isActive);
  });
  const box = document.getElementById('mpToolSnippet');
  if (box) box.value = renderToolSnippet(window.__mpTool);
  if (copyNow) copyField('mpToolSnippet', 'Tool Setup (' + window.__mpTool + ')');
}

function onModuleFilterInput() {
  window.__mpPinnedId = null;
  updateModuleProxyPreview();
}

function resetModuleProxyAccount() {
  window.__mpPinnedId = null;
  ['mpFilterPool', 'mpFilterCountry', 'mpFilterSession'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  updateModuleProxyPreview();
  showToast('Module Proxy reset to auto-rotation', false);
}

function connectProxyToModule(id, pool, country) {
  if (!id) return;
  window.__mpPinnedId = id;
  const poolEl = document.getElementById('mpFilterPool');
  const ccEl = document.getElementById('mpFilterCountry');
  const sessEl = document.getElementById('mpFilterSession');
  if (poolEl) poolEl.value = (pool && pool !== 'default') ? pool : '';
  if (ccEl) ccEl.value = (country && country !== '-') ? country : '';
  if (sessEl) sessEl.value = '';
  updateModuleProxyPreview();
  document.getElementById('module-proxy')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  showToast('Module Proxy connected to ' + id, false);
}

function copyModuleProxyJson() {
  const s = getModuleProxyState();
  const payload = JSON.stringify({
    protocol: 'http',
    server_address: s.host,
    port: s.port,
    account: s.account,
    password: s.password,
    server: s.server,
    http_proxy: s.url,
    https_proxy: s.url,
    playwright_config: { server: s.server, username: s.account, password: s.password }
  }, null, 2);
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(payload).then(() => showToast('Copied Module Proxy JSON', false));
  }
}

async function testModuleProxyConnection(btn) {
  const s = getModuleProxyState();
  const scheme = document.getElementById('mpTestScheme')?.value || 'https';
  const target_url = scheme + '://api.ipify.org?format=json';
  const localTestUrl = 'http://' + encodeProxyUserinfo(s.account) + ':' + s.password + '@127.0.0.1:' + s.port;
  const banner = document.getElementById('moduleProxyTestResult');
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Testing...'; }
  try {
    const data = await postJson('/proxies/test', { url: localTestUrl, target_url, record_health: false, timeout_secs: 10 });
    const r = data.result;
    if (r) {
      const msg = (r.ok ? '✅ Module Proxy Connected (' + scheme.toUpperCase() + ')' : '❌ Module Proxy Test Failed (' + scheme.toUpperCase() + ')')
        + ' | ' + s.server + (r.exit_ip ? (' | Exit IP: ' + r.exit_ip) : '')
        + (r.http_status ? (' | HTTP ' + r.http_status) : '')
        + ' (' + r.latency_ms + 'ms)' + (r.error ? (' — ' + r.error) : '');
      if (banner) {
        banner.style.display = 'block';
        banner.style.background = r.ok ? 'rgba(63,185,80,0.12)' : 'rgba(248,81,73,0.12)';
        banner.style.color = r.ok ? '#3fb950' : '#f85149';
        banner.textContent = msg;
      }
      showToast(msg, !r.ok);
    } else {
      const errMsg = data.error || JSON.stringify(data);
      if (banner) {
        banner.style.display = 'block';
        banner.style.background = 'rgba(248,81,73,0.12)';
        banner.style.color = '#f85149';
        banner.textContent = '❌ Module Proxy test error: ' + errMsg;
      }
      showToast('Test failed: ' + errMsg, true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig || '🧪 Test Module Proxy'; }
  }
}

function setModuleHostMode(mode) {
  const hostInput = document.getElementById('mpServerHost');
  if (!hostInput) return;
  const originHost = hostInput.dataset.originHost || hostInput.value || '127.0.0.1';
  hostInput.value = mode === 'local' ? '127.0.0.1' : originHost;
  document.querySelectorAll('.host-mode-btn').forEach((btn) => {
    const active = btn.dataset.hostMode === mode;
    btn.classList.toggle('active', active);
    btn.classList.toggle('btn-secondary', !active);
  });
  updateModuleProxyPreview();
}

function copySshTunnel() {
  const hostInput = document.getElementById('mpServerHost');
  const originHost = hostInput?.dataset.originHost || hostInput?.value || 'YOUR_SERVER_IP';
  const s = getModuleProxyState();
  const cmd = 'ssh -N -L ' + s.port + ':127.0.0.1:' + s.port + ' ubuntu@' + originHost;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(cmd).then(() => showToast('Copied SSH tunnel! Next switch Target to 127.0.0.1', false));
  }
  setModuleHostMode('local');
}

function updateModuleProxyPreview() {
  const s = getModuleProxyState();
  const accEl = document.getElementById('mpAccount');
  if (accEl) accEl.value = s.account;
  const urlEl = document.getElementById('mpFullUrl');
  if (urlEl) urlEl.value = s.url;
  const box = document.getElementById('mpToolSnippet');
  if (box) box.value = renderToolSnippet(window.__mpTool || '4field');
}

async function saveModuleProxyPassword(clearPw) {
  const raw = clearPw ? '' : (document.getElementById('mpNewPassword')?.value || '').trim();
  if (!clearPw && !raw) {
    showToast('Please enter a public proxy password', true);
    return;
  }
  try {
    const data = await postJson('/config', { proxy_password: raw });
    if (data.status === 'success' || data.status === 'ok') {
      const pwEl = document.getElementById('mpPassword');
      if (pwEl) pwEl.value = clearPw ? 'x' : raw;
      const inputEl = document.getElementById('mpNewPassword');
      if (inputEl) inputEl.value = '';
      updateModuleProxyPreview();
      showToast(clearPw ? 'Module proxy password cleared' : 'Public proxy password updated', false);
    } else {
      showToast('Failed to update password: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function saveModuleProxyPort() {
  const raw = (document.getElementById('mpPort')?.value || '').trim();
  const port = Number(raw);
  if (raw === '' || !Number.isInteger(port) || port < 0 || port > 65535) {
    showToast('Please enter a valid port value (0-65535)', true);
    return;
  }
  try {
    const data = await postJson('/config', { proxy_listener_port: port });
    if (data.status === 'success' || data.status === 'ok') {
      showToast('Module proxy port saved (' + port + '). Restart module to rebind listener.', false);
      updateModuleProxyPreview();
    } else {
      showToast('Save failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

function copyField(inputId, label) {
  const el = document.getElementById(inputId);
  if (!el) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(el.value).then(() => showToast('Copied ' + label, false));
  } else {
    el.select();
    document.execCommand('copy');
    showToast('Copied ' + label, false);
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

  const proxies = lines.map(url => ({ url, country, tags, pool_name }));
  try {
    const data = await postJson('/proxies/add', { proxies });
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

function filterLogs() {
  const q = (document.getElementById('logSearch')?.value || '').toLowerCase();
  const rows = document.querySelectorAll('#logsTable tbody tr[data-log-row]');
  rows.forEach((tr) => {
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  });
}

function toggleRulePoolInput() {
  const mode = document.getElementById('ruleAction')?.value;
  const poolInput = document.getElementById('rulePool');
  if (poolInput) {
    poolInput.style.display = mode === 'pool' ? 'inline-block' : 'none';
  }
}

function initAutoRefresh() {
  const enabled = localStorage.getItem('pg_auto_refresh') === '1';
  const indicator = document.getElementById('autoRefreshState');
  if (indicator) indicator.textContent = enabled ? 'ON (10s)' : 'OFF';
  if (enabled) {
    window.__autoRefreshTimer = setInterval(() => {
      const activeTag = document.activeElement?.tagName;
      if (activeTag !== 'INPUT' && activeTag !== 'TEXTAREA' && activeTag !== 'SELECT') {
        location.reload();
      }
    }, 10000);
  }
}

function toggleAutoRefresh() {
  const next = localStorage.getItem('pg_auto_refresh') !== '1';
  localStorage.setItem('pg_auto_refresh', next ? '1' : '0');
  showToast('Auto-refresh ' + (next ? 'enabled (10s)' : 'disabled'), false);
  setTimeout(() => location.reload(), 300);
}

initAutoRefresh();
updateModuleProxyPreview();
"#;
