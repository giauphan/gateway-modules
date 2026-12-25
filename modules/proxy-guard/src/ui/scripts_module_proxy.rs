//! Module Proxy 4-field builder, tool snippet generator, and probe scripts.
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

pub const MODULE_PROXY_JS: &str = r#"
function encodeProxyUserinfo(s) {
  return encodeURIComponent(String(s || '')).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

function escapeSnippetSingle(s) {
  return String(s || '').replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\r/g, '\\r').replace(/\n/g, '\\n');
}

function escapeSnippetDouble(s) {
  return String(s || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\r/g, '\\r').replace(/\n/g, '\\n');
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
  const reg = cc ? '' : (document.getElementById('mpFilterRegion')?.value || '').trim().toUpperCase();
  const loc = cc || (reg ? ('region-' + reg) : '');
  const sess = (document.getElementById('mpFilterSession')?.value || '').trim();
  const prov = (document.getElementById('mpFilterProvider')?.value || '').trim().toLowerCase();
  const dynamicClean = !!document.getElementById('mpDynamicClean')?.checked;
  const roundRobin = !!document.getElementById('mpRoundRobin')?.checked;
  const pass = document.getElementById('mpPassword')?.value || 'x';
  let account = 'auto';
  if (window.__mpPinnedId) {
    account = 'id-' + window.__mpPinnedId;
  } else if (roundRobin) {
    if (prov) {
      account = pool + '~' + loc + '~' + sess + '~' + prov + '~rr';
    } else if (pool || loc || sess) {
      account = pool + '~' + loc + '~' + sess + '~rr';
    } else {
      account = 'rr';
    }
  } else if (dynamicClean) {
    if (prov) {
      account = pool + '~' + loc + '~' + sess + '~' + prov + '~clean';
    } else if (pool || loc || sess) {
      account = pool + '~' + loc + '~' + sess + '~clean';
    } else {
      account = 'clean';
    }
  } else if (prov) {
    account = pool + '~' + loc + '~' + sess + '~' + prov;
  } else if (pool || loc || sess) {
    account = pool + '~' + loc + '~' + sess;
  }
  const url = protocol + '://' + encodeProxyUserinfo(account) + ':' + encodeProxyUserinfo(pass) + '@' + host + ':' + port;
  const server = protocol + '://' + host + ':' + port;
  return { protocol, host, port, account, password: pass, url, server };
}

function renderToolSnippet(tool) {
  const s = getModuleProxyState();
  const browserServer = s.protocol === 'socks5' ? ('http://' + s.host + ':' + s.port) : s.server;
  const browserNoteTs = s.protocol === 'socks5'
    ? '// Browser engines reject authenticated socks5://; port ' + s.port + ' bridges HTTP & SOCKS5 to the same pool\n'
    : '';
  const browserNotePy = s.protocol === 'socks5'
    ? '# Browser engines reject authenticated socks5://; port ' + s.port + ' bridges HTTP & SOCKS5 to the same pool\n'
    : '';
  const bSrv1 = escapeSnippetSingle(browserServer);
  const bSrv2 = escapeSnippetDouble(browserServer);
  const acc1 = escapeSnippetSingle(s.account);
  const acc2 = escapeSnippetDouble(s.account);
  const pw1 = escapeSnippetSingle(s.password);
  const pw2 = escapeSnippetDouble(s.password);
  const url2 = escapeSnippetDouble(s.url);
  if (tool === 'playwright_ts') {
    return browserNoteTs + "const browser = await chromium.launch({\n  proxy: { server: '" + bSrv1 + "', username: '" + acc1 + "', password: '" + pw1 + "' }\n});";
  }
  if (tool === 'playwright_py') {
    return browserNotePy + 'browser = p.chromium.launch(\n  proxy={"server": "' + bSrv2 + '", "username": "' + acc2 + '", "password": "' + pw2 + '"}\n)';
  }
  if (tool === 'puppeteer') {
    return browserNoteTs + "const browser = await puppeteer.launch({ args: ['--proxy-server=" + bSrv1 + "'] });\nconst page = await browser.newPage();\nawait page.authenticate({ username: '" + acc1 + "', password: '" + pw1 + "' });";
  }
  if (tool === 'camoufox') {
    return browserNotePy + 'with Camoufox(\n  proxy={"server": "' + bSrv2 + '", "username": "' + acc2 + '", "password": "' + pw2 + '"},\n  firefox_user_prefs={"media.gmp-provider.enabled": False, "media.gmp-gmpopenh264.enabled": False, "app.update.auto": False}\n) as browser:\n  page = browser.new_page()';
  }
  if (tool === 'python_http') {
    return 'import httpx\nproxies = {"http://": "' + url2 + '", "https://": "' + url2 + '"}\nresp = httpx.get("https://api.ipify.org?format=json", proxies=proxies, timeout=15)';
  }
  if (tool === 'curl') {
    if (s.protocol === 'socks5') {
      const socks5hUrl = escapeSnippetDouble(s.url.replace(/^socks5:\/\//, 'socks5h://'));
      return 'export ALL_PROXY="' + socks5hUrl + '"\ncurl -x "' + socks5hUrl + '" https://api.ipify.org?format=json';
    }
    return 'export HTTP_PROXY="' + url2 + '"\nexport HTTPS_PROXY="' + url2 + '"\ncurl -x "' + url2 + '" https://api.ipify.org?format=json';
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

function onModuleFilterInput(source) {
  window.__mpPinnedId = null;
  if (source === 'region') {
    const regEl = document.getElementById('mpFilterRegion');
    const ccEl = document.getElementById('mpFilterCountry');
    if (regEl?.value && ccEl) ccEl.value = '';
  } else if (source === 'country') {
    const regEl = document.getElementById('mpFilterRegion');
    const ccEl = document.getElementById('mpFilterCountry');
    if ((ccEl?.value || '').trim() && regEl) regEl.value = '';
  } else if (source === 'round_robin') {
    const rrEl = document.getElementById('mpRoundRobin');
    const dcEl = document.getElementById('mpDynamicClean');
    if (rrEl?.checked && dcEl) dcEl.checked = false;
  } else if (source === 'dynamic_clean') {
    const rrEl = document.getElementById('mpRoundRobin');
    const dcEl = document.getElementById('mpDynamicClean');
    if (dcEl?.checked && rrEl) rrEl.checked = false;
  }
  updateModuleProxyPreview();
}

function resetModuleProxyAccount() {
  window.__mpPinnedId = null;
  syncQuickSelect('mpFilterPoolSelect', 'mpFilterPool', '');
  ['mpFilterCountry', 'mpFilterRegion', 'mpFilterSession', 'mpFilterProvider'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  const dcEl = document.getElementById('mpDynamicClean');
  if (dcEl) dcEl.checked = false;
  const rrEl = document.getElementById('mpRoundRobin');
  if (rrEl) rrEl.checked = false;
  updateModuleProxyPreview();
  showToast('Module Proxy reset to auto-rotation', false);
}

function connectProxyToModule(id, pool, country, region) {
  if (!id) return;
  window.__mpPinnedId = id;
  syncQuickSelect('mpFilterPoolSelect', 'mpFilterPool', (pool && pool !== 'default') ? pool : '');
  const ccEl = document.getElementById('mpFilterCountry');
  const regEl = document.getElementById('mpFilterRegion');
  const sessEl = document.getElementById('mpFilterSession');
  const hasFixedCountry = country && country !== '-' && !String(country).startsWith('REGION:');
  if (ccEl) ccEl.value = hasFixedCountry ? country : '';
  if (regEl) regEl.value = (!hasFixedCountry && region) ? region : '';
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

async function saveClientAllowlist() {
  const raw = (document.getElementById('mpClientAllowlist')?.value || '').trim();
  try {
    const data = await postJson('/config', { client_ip_allowlist: raw });
    if (data.status === 'success' || data.status === 'ok') {
      const list = data.config?.client_ip_allowlist || [];
      showToast(list.length ? ('Client IP allowlist saved (' + list.length + ' rule(s))') : 'Client IP allowlist cleared (all IPs allowed)', false);
    } else {
      showToast('Save failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function saveResiAllowedProviders(clearAll) {
  const inp = document.getElementById('mpResiAllowedProviders');
  const raw = clearAll ? '' : (inp?.value || '').trim();
  try {
    const data = await postJson('/config', { resi_allowed_providers: raw });
    if (data.status === 'success' || data.status === 'ok') {
      const list = data.config?.resi_allowed_providers || [];
      if (inp) inp.value = list.join(', ');
      showToast(
        list.length
          ? ('RESI restricted to providers: ' + list.join(', '))
          : 'RESI provider restriction cleared (all providers allowed)',
        false
      );
    } else {
      showToast('Save failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function saveMaxConcurrentPerProxy() {
  const raw = (document.getElementById('mpMaxConcurrent')?.value || '').trim();
  const limit = Number(raw);
  if (raw === '' || !Number.isInteger(limit) || limit < 0 || limit > 1024) {
    showToast('Please enter a valid limit (0-1024, 0 = unlimited)', true);
    return;
  }
  try {
    const data = await postJson('/config', { max_concurrent_per_proxy: limit });
    if (data.status === 'success' || data.status === 'ok') {
      showToast(limit === 0 ? 'Max concurrent per proxy set to unlimited' : ('Max concurrent per proxy saved (' + limit + ')'), false);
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
