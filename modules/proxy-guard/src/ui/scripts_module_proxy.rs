//! Module Proxy 4-field builder, tool snippet generator, and probe scripts.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

pub const MODULE_PROXY_JS: &str = r#"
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
"#;
