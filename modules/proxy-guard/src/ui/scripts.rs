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
      const isGroup = !!(data.group_test && Array.isArray(data.group_results));
      const summary = isGroup
        ? ((r.ok ? (data.healthy_count === data.group_size ? '✅ Group Test' : '⚠️ Partial Group Test') : '❌ Group Test Failed')
            + ' [' + r.proxy_id + '] ' + data.healthy_count + '/' + data.group_size + ' healthy (avg ' + r.latency_ms + 'ms)'
            + ipPart + (r.error ? (' — ' + r.error) : ''))
        : ((r.ok ? '✅ OK' : '❌ Failed') + ' [' + r.proxy_id + '] ' + statusPart + ' (' + r.latency_ms + 'ms)' + ipPart + (r.error ? (' — ' + r.error) : ''));
      if (banner) {
        if (isGroup && typeof renderGroupTestBanner === 'function') {
          renderGroupTestBanner(banner, data, summary);
        } else {
          banner.style.display = 'block';
          banner.style.background = r.ok ? 'rgba(63,185,80,0.12)' : 'rgba(248,81,73,0.12)';
          banner.style.color = r.ok ? '#3fb950' : '#f85149';
          banner.textContent = summary;
        }
      }
      const tr = btn ? btn.closest('tr') : null;
      if (tr) {
        const okEl = tr.querySelector('.success-count');
        const failEl = tr.querySelector('.fail-count');
        const statusTd = tr.querySelector('.status-cell') || (tr.cells && tr.cells[9]);
        if (r.ok) {
          if (okEl) okEl.textContent = String((parseInt(okEl.textContent || '0', 10) || 0) + 1);
          if (failEl) failEl.textContent = '0';
          if (statusTd) {
            statusTd.textContent = '';
            const badge = document.createElement('span');
            const isPartial = isGroup && data.healthy_count < data.group_size;
            badge.className = 'badge ' + (isPartial ? 'warn' : 'ok');
            badge.textContent = isPartial ? ('Partial ' + data.healthy_count + '/' + data.group_size) : 'Healthy';
            statusTd.appendChild(badge);
            if (isPartial && r.error) {
              const errDiv = document.createElement('div');
              errDiv.style.cssText = 'margin-top:4px;max-width:260px;font-size:11px;color:#d29922;white-space:normal;word-break:break-word;line-height:1.3;';
              errDiv.textContent = r.error;
              statusTd.appendChild(errDiv);
            }
          }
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

function encodeProxyUserinfo(s) {
  return String(s || '').replace(/:/g, '%3A');
}

function onQuickSelectChange(selectId, inputId, onChangeCb) {
  const sel = document.getElementById(selectId);
  const inp = document.getElementById(inputId);
  if (!sel || !inp) return;
  if (sel.value === '__custom__') {
    if (inp.dataset.fromPreset === '1') {
      inp.value = '';
    }
    inp.dataset.fromPreset = '0';
    inp.style.display = 'inline-block';
    inp.focus();
  } else {
    inp.value = sel.value;
    inp.style.display = 'none';
    inp.dataset.fromPreset = sel.value ? '1' : '0';
  }
  if (typeof onChangeCb === 'function') onChangeCb();
}

function syncQuickSelect(selectId, inputId, rawVal) {
  const sel = document.getElementById(selectId);
  const inp = document.getElementById(inputId);
  const val = String(rawVal || '').trim();
  if (!sel || !inp) {
    if (inp) inp.value = val;
    return;
  }
  const opts = Array.from(sel.options);
  const matchOpt = opts.find((opt) => opt.value !== '__custom__' && opt.value === val)
    || opts.find((opt) => opt.value !== '__custom__' && opt.value.toLowerCase() === val.toLowerCase());
  if (val === '') {
    sel.value = '';
    inp.value = '';
    inp.style.display = 'none';
    inp.dataset.fromPreset = '0';
  } else if (matchOpt) {
    sel.value = matchOpt.value;
    inp.value = matchOpt.value;
    inp.style.display = 'none';
    inp.dataset.fromPreset = '1';
  } else {
    sel.value = '__custom__';
    inp.value = val;
    inp.style.display = 'inline-block';
    inp.dataset.fromPreset = '0';
  }
}

function getModuleProxyState() {
  const protoRaw = (document.getElementById('mpProtocol')?.value || 'http').trim().toLowerCase();
  const protocol = protoRaw === 'socks5' ? 'socks5' : 'http';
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
  const url = protocol + '://' + encodeProxyUserinfo(account) + ':' + encodeProxyUserinfo(pass) + '@' + host + ':' + port;
  const server = protocol + '://' + host + ':' + port;
  return { protocol, host, port, account, password: pass, url, server };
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
    if (s.protocol === 'socks5') {
      return 'export ALL_PROXY="' + s.url + '"\ncurl -x "' + s.url + '" https://api.ipify.org?format=json';
    }
    return 'export HTTP_PROXY="' + s.url + '"\nexport HTTPS_PROXY="' + s.url + '"\ncurl -x "' + s.url + '" https://api.ipify.org?format=json';
  }
  return 'Type: ' + s.protocol.toUpperCase() + '\nServer address: ' + s.host + '\nPort: ' + s.port + '\nAccount: ' + s.account + '\nPassword: ' + s.password;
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
  syncQuickSelect('mpFilterPoolSelect', 'mpFilterPool', '');
  ['mpFilterCountry', 'mpFilterSession'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  updateModuleProxyPreview();
  showToast('Module Proxy reset to auto-rotation', false);
}

function connectProxyToModule(id, pool, country) {
  if (!id) return;
  window.__mpPinnedId = id;
  syncQuickSelect('mpFilterPoolSelect', 'mpFilterPool', (pool && pool !== 'default') ? pool : '');
  const ccEl = document.getElementById('mpFilterCountry');
  const sessEl = document.getElementById('mpFilterSession');
  if (ccEl) ccEl.value = (country && country !== '-') ? country : '';
  if (sessEl) sessEl.value = '';
  updateModuleProxyPreview();
  document.getElementById('module-proxy')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  showToast('Module Proxy connected to ' + id, false);
}

function copyModuleProxyJson() {
  const s = getModuleProxyState();
  const data = {
    protocol: s.protocol,
    server_address: s.host,
    port: s.port,
    account: s.account,
    password: s.password,
    server: s.server,
    http_proxy: s.url,
    https_proxy: s.url,
    playwright_config: { server: s.server, username: s.account, password: s.password }
  };
  if (s.protocol === 'socks5') {
    data.socks5_proxy = s.url;
  }
  const payload = JSON.stringify(data, null, 2);
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(payload).then(() => showToast('Copied Module Proxy JSON', false));
  }
}

async function testModuleProxyConnection(btn) {
  const s = getModuleProxyState();
  const scheme = document.getElementById('mpTestScheme')?.value || 'https';
  const target_url = scheme + '://api.ipify.org?format=json';
  const localTestUrl = s.protocol + '://' + encodeProxyUserinfo(s.account) + ':' + encodeProxyUserinfo(s.password) + '@127.0.0.1:' + s.port;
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
