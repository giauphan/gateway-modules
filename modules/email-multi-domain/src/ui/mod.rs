//! Zero-CDN Embedded Web Dashboard (`/custom/email-multi-domain/ui`).

use crate::rpc::html_escape;
use crate::service::EmailMultiDomainService;

const DASHBOARD_CSS: &str = r#"
  :root {
    --bg: #0b1020; --panel: #131b31; --border: #233055;
    --text: #e6ecff; --muted: #93a3cc; --accent: #4f8cff;
    --ok: #22c55e; --warn: #f59e0b; --danger: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 24px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text);
  }
  .wrap { max-width: 1220px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; padding-bottom: 16px; border-bottom: 1px solid var(--border); margin-bottom: 20px;
  }
  h1 { font-size: 1.35rem; margin: 0; }
  .badge {
    display: inline-block; padding: 4px 10px; border-radius: 999px;
    font-size: 0.78rem; font-weight: 600; background: #1a2747; border: 1px solid var(--border);
  }
  .badge.sync-ok { border-color: rgba(34,197,94,0.45); color: #86efac; }
  .badge.sync-err { border-color: rgba(239,68,68,0.5); color: #fca5a5; background: rgba(127,29,29,0.35); }
  .grid { display: grid; grid-template-columns: 1.05fr 1.15fr; gap: 16px; margin-bottom: 18px; }
  @media (max-width: 920px) { .grid { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px;
  }
  .card h2 { margin: 0 0 12px; font-size: 1rem; color: #c7d6ff; }
  label { display: block; font-size: 0.79rem; color: var(--muted); margin-bottom: 4px; }
  input:not([type="checkbox"]), textarea {
    width: 100%; padding: 8px 10px; border-radius: 8px;
    border: 1px solid var(--border); background: #0d1428; color: var(--text);
    font-size: 0.86rem; margin-bottom: 10px;
  }
  button {
    padding: 7px 12px; border-radius: 8px; border: none; cursor: pointer;
    font-weight: 600; font-size: 0.82rem; background: var(--accent); color: #fff;
    transition: opacity 0.14s, background 0.14s;
  }
  button:disabled { opacity: 0.65; cursor: wait; }
  button.sec { background: #223056; color: var(--text); }
  button.ok { background: rgba(34,197,94,0.2); color: #4ade80; border: 1px solid rgba(34,197,94,0.45); }
  button.danger { background: rgba(239,68,68,0.2); color: #f87171; border: 1px solid rgba(239,68,68,0.4); }
  button.sm { padding: 4px 9px; font-size: 0.76rem; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  th, td { text-align: left; padding: 8px 7px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { color: var(--muted); font-weight: 600; font-size: 0.78rem; }
  tr.dom-row { cursor: pointer; transition: background 0.12s; }
  tr.dom-row:hover, tr.dom-row.active { background: rgba(79,140,255,0.11); }
  code {
    background: #0a1022; padding: 2px 6px; border-radius: 5px;
    border: 1px solid #1e2b4d; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .otp-pill {
    background: rgba(34,197,94,0.16); color: #4ade80; border: 1px solid rgba(34,197,94,0.4);
    padding: 2px 8px; border-radius: 6px; font-weight: 700; font-family: monospace;
  }
  .dns-box, .test-box {
    background: #0b1224; border: 1px solid var(--border); border-radius: 10px;
    padding: 12px; margin-top: 10px;
  }
  .mode-tag {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.73rem;
    font-weight: 700; margin-bottom: 6px;
  }
  .mode-shared { background: rgba(34,197,94,0.16); color: #4ade80; border: 1px solid rgba(34,197,94,0.4); }
  .mode-ded { background: rgba(79,140,255,0.16); color: #93c5fd; border: 1px solid rgba(79,140,255,0.35); }
  .step-row {
    padding: 8px 10px; border-radius: 8px; background: #0f172e; border: 1px solid #1f2d52;
    margin-top: 7px; font-size: 0.82rem;
  }
  .st-pass { color: #4ade80; font-weight: 700; }
  .st-warn { color: #fbbf24; font-weight: 700; }
  .st-fail { color: #f87171; font-weight: 700; }
  pre {
    background: #090e1d; padding: 12px; border-radius: 8px; border: 1px solid var(--border);
    overflow-x: auto; font-size: 0.8rem; white-space: pre-wrap;
  }
"#;

const DOMAINS_AND_INBOX_HTML: (&str, &str) = (
    r#"    <div class="card">
      <h2>🌐 Manage Catch-All Domains</h2>
      <label>Add Domains (comma or newline separated — click any domain row to view DNS &amp; Test)</label>
      <textarea id="domainsInput" rows="2" placeholder="xinrojohn.qd.je, kingkingone.dpdns.org"></textarea>
      <div class="row">
        <button type="button" data-action="add-domains">+ Save Domains</button>
        <button type="button" class="sec" data-action="gen-email">🎲 Generate Catch-All Email</button>
        <code id="generatedEmail" style="display:none"></code>
      </div>
      <div style="margin-top:14px;max-height:290px;overflow:auto">
        <table>
          <thead><tr><th>Domain</th><th>Emails</th><th>Unread</th><th>DNS &amp; Diagnostics</th><th></th></tr></thead>
          <tbody id="domainsBody"><tr><td colspan="5">Loading...</td></tr></tbody>
        </table>
      </div>
    </div>"#,
    r#"  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <h2 style="margin:0">📥 Live Catch-All Inbox &amp; Extracted OTPs</h2>
      <div class="row">
        <input id="filterTo" placeholder="Filter recipient or domain..." style="width:240px;margin:0">
        <button type="button" class="sec" data-action="filter-mail">Filter</button>
        <button type="button" class="sec" data-action="clear-filter">Clear</button>
      </div>
    </div>
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr><th>Time</th><th>To</th><th>From</th><th>Subject</th><th>OTP</th><th>Verify Link</th><th></th></tr>
        </thead>
        <tbody id="emailsBody"><tr><td colspan="7">Loading...</td></tr></tbody>
      </table>
    </div>
    <pre id="mailDetail" style="display:none;margin-top:12px"></pre>
  </div>"#,
);

const DASHBOARD_JS: &str = r##"
const BASE = (() => {
  const p = (window.location.pathname || '').replace(/\/+$/, '');
  for (const sfx of ['/v1/config-page', '/config-page', '/dashboard', '/settings', '/config', '/ui']) {
    if (p.endsWith(sfx)) return p.slice(0, -sfx.length);
  }
  return p;
})();
let DOMAINS_CACHE = [];
let ACTIVE_DOMAIN = '';
let REFRESH_IN_FLIGHT = null;
let AUTO_REFRESH_TIMER = null;

function showSyncStatus(text, tone, isLoginLink) {
  const el = document.getElementById('syncBadge');
  if (!el) return;
  el.className = 'badge' + (tone === 'ok' ? ' sync-ok' : (tone === 'err' ? ' sync-err' : ''));
  if (isLoginLink) {
    const next = encodeURIComponent(window.location.pathname + window.location.search);
    el.innerHTML = '⚠ Session expired — <a href="/login?next=' + next + '" style="color:#fff;text-decoration:underline">Sign in</a>';
  } else {
    el.textContent = text;
  }
}

function buildApiUrl(path, method) {
  const clean = path.startsWith('/') ? path : ('/' + path);
  if (method !== 'GET') return BASE + clean;
  const sep = clean.includes('?') ? '&' : '?';
  return BASE + clean + sep + '_ts=' + Date.now();
}

async function api(path, opts) {
  const o = Object.assign({}, opts || {});
  const method = String(o.method || 'GET').toUpperCase();
  const hdrs = Object.assign({ 'Accept': 'application/json', 'Cache-Control': 'no-cache' }, o.headers || {});
  if (o.body != null && !hdrs['Content-Type']) {
    hdrs['Content-Type'] = 'application/json';
  }
  const res = await fetch(buildApiUrl(path, method), Object.assign({}, o, {
    method,
    headers: hdrs,
    cache: 'no-store',
    credentials: 'same-origin'
  }));
  if (res.redirected && res.url && res.url.includes('/login')) {
    showSyncStatus('', 'err', true);
    throw new Error('Session expired — please sign in');
  }
  if (res.status === 401) {
    showSyncStatus('', 'err', true);
    throw new Error('Authentication required (HTTP 401)');
  }
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  if (!ct.includes('application/json')) {
    const txt = await res.text();
    if (txt.includes('login-submit-btn') || txt.includes('/login')) {
      showSyncStatus('', 'err', true);
      throw new Error('Session expired — please sign in');
    }
    throw new Error('Unexpected response (HTTP ' + res.status + ')');
  }
  const data = await res.json();
  if (!res.ok && data && data.error) {
    const msg = typeof data.error === 'string' ? data.error : (data.error.message || JSON.stringify(data.error));
    throw new Error(msg);
  }
  return data;
}

function esc(s) {
  const d = document.createElement('div');
  d.textContent = s == null ? '' : String(s);
  return d.innerHTML;
}
function copyText(val, btn) {
  if (!val || !navigator.clipboard) return;
  navigator.clipboard.writeText(val).then(() => {
    if (!btn) return;
    const prev = btn.textContent;
    btn.textContent = '✓ Copied';
    setTimeout(() => { btn.textContent = prev; }, 1100);
  });
}

function renderRecordTable(rows) {
  if (!rows || !rows.length) return '';
  const body = rows.map(r => {
    const prio = r.priority != null ? String(r.priority) : '-';
    return `<tr>
      <td><code>${esc(r.record_type)}</code></td>
      <td><code>${esc(r.name)}</code></td>
      <td>${esc(prio)}</td>
      <td><code>${esc(r.value)}</code></td>
      <td><button type="button" class="sec sm" data-action="copy" data-copy="${esc(r.value)}">Copy</button></td>
    </tr>`;
  }).join('');
  return `<table>
    <thead><tr><th>Type</th><th>Name</th><th>Prio</th><th>Value / Target</th><th></th></tr></thead>
    <tbody>${body}</tbody>
  </table>`;
}

function selectDomainDns(domainName) {
  const item = DOMAINS_CACHE.find(d => d.domain === domainName);
  if (!item || !item.dns) return;
  ACTIVE_DOMAIN = item.domain;
  document.querySelectorAll('tr.dom-row').forEach(tr => {
    tr.classList.toggle('active', tr.getAttribute('data-domain') === ACTIVE_DOMAIN);
  });
  const dns = item.dns;
  const panel = document.getElementById('dnsConfigPanel');
  const recs = Array.isArray(dns.records) ? dns.records : [];
  const sharedRows = recs.filter(r => r.mode === 'quick_shared_mx');
  const dedicatedRows = recs.filter(r => r.mode !== 'quick_shared_mx');

  let html = `<div class="row" style="justify-content:space-between;margin-bottom:8px">
    <div><strong>📋 DNS Config:</strong> <code>${esc(item.domain)}</code></div>
    <button type="button" class="ok sm" data-action="test-dom" data-domain="${esc(item.domain)}">🧪 Test Domain</button>
  </div>`;

  if (dns.uses_shared_mx && sharedRows.length) {
    html += `<div style="margin-bottom:10px">
      <span class="mode-tag mode-shared">★ Recommended: 1-Record Quick Shared MX</span>
      <div style="font-size:0.79rem;color:var(--muted);margin-bottom:6px">
        Point only 1 MX record to your primary mail host (<code>${esc(dns.mx_host)}</code>):
      </div>
      ${renderRecordTable(sharedRows)}
    </div>
    <details>
      <summary style="cursor:pointer;font-size:0.8rem;color:var(--muted)">
        Alternative: Dedicated Subdomain (A + MX) &amp; Optional SPF
      </summary>
      <div style="margin-top:6px">${renderRecordTable(dedicatedRows)}</div>
    </details>`;
  } else {
    html += `<div>
      <span class="mode-tag mode-ded">Primary Mail Host Records (A + MX + SPF)</span>
      ${renderRecordTable(dedicatedRows.length ? dedicatedRows : recs)}
    </div>`;
  }
  panel.innerHTML = html;
}

async function runDomainTest(domainName) {
  if (!domainName) return;
  selectDomainDns(domainName);
  const box = document.getElementById('testResultBox');
  box.style.display = 'block';
  box.innerHTML = `<div style="color:var(--muted);font-size:0.84rem">⏳ Testing DNS MX/A &amp; live ESMTP OTP roundtrip for <code>${esc(domainName)}</code>...</div>`;
  try {
    const res = await api('/domains/test', {
      method: 'POST',
      body: JSON.stringify({ domain: domainName, cleanup: true })
    });
    if (res.error) {
      box.innerHTML = `<div class="st-fail">❌ ${esc(res.error)}</div>`;
      return;
    }
    const headline = res.ready_for_internet_mail
      ? `<span class="st-pass">✅ READY FOR INTERNET MAIL</span>`
      : (res.pipeline_ok
          ? `<span class="st-warn">⚠️ LOCAL OTP PIPELINE OK — VERIFY PUBLIC DNS MX</span>`
          : `<span class="st-fail">❌ DIAGNOSTIC FAILED</span>`);
    const stepsHtml = (res.steps || []).map(s => {
      const cls = s.status === 'pass' ? 'st-pass' : (s.status === 'warn' ? 'st-warn' : 'st-fail');
      const tag = (s.status || 'info').toUpperCase();
      return `<div class="step-row">
        <div class="row" style="justify-content:space-between">
          <strong>${esc(s.label)}</strong>
          <span class="${cls}">[${esc(tag)}]</span>
        </div>
        <div style="color:var(--muted);margin-top:4px">${esc(s.detail)}</div>
      </div>`;
    }).join('');
    box.innerHTML = `<div class="row" style="justify-content:space-between">
        <div><strong>🧪 Diagnostic:</strong> <code>${esc(res.domain)}</code></div>
        <div>${headline}</div>
      </div>${stepsHtml}`;
    await loadDomains(true);
  } catch (err) {
    box.innerHTML = `<div class="st-fail">❌ Request failed: ${esc(err && err.message ? err.message : err)}</div>`;
  }
}

async function loadHealth() {
  const h = await api('/health');
  const badge = document.getElementById('smtpBadge');
  if (badge && h) {
    const port = Number(h.smtp_port || h.smtp_configured_port || 0);
    const mode = h.smtp_listening
      ? ('ESMTP :' + port + ' (STARTTLS: ' + (h.starttls ? 'ON' : 'OFF') + ')')
      : (port > 0 ? ('Configured ESMTP :' + port) : 'Webhook / Gateway Mode');
    badge.textContent = mode + ' · ' + Number(h.email_count || 0) + ' emails (' + Number(h.unread_count || 0) + ' unread)';
  }
  return h;
}

async function loadDomains(keepSelection) {
  const res = await api('/domains');
  const tbody = document.getElementById('domainsBody');
  DOMAINS_CACHE = Array.isArray(res.domains) ? res.domains : [];
  if (DOMAINS_CACHE.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" style="color:var(--muted)">No domains added yet. Add a domain above.</td></tr>';
    return res;
  }
  tbody.innerHTML = DOMAINS_CACHE.map(d => {
    const isAct = d.domain === ACTIVE_DOMAIN ? ' active' : '';
    return `<tr class="dom-row${isAct}" data-action="show-dns" data-domain="${esc(d.domain)}">
      <td><code>${esc(d.domain)}</code></td>
      <td>${Number(d.emails_received || 0)}</td>
      <td>${Number(d.unread_count || 0)}</td>
      <td class="row" style="gap:5px">
        <button type="button" class="sec sm" data-action="show-dns" data-domain="${esc(d.domain)}">📋 DNS Config</button>
        <button type="button" class="ok sm" data-action="test-dom" data-domain="${esc(d.domain)}">🧪 Test</button>
      </td>
      <td><button type="button" class="danger sm" data-action="del-dom" data-domain="${esc(d.domain)}">×</button></td>
    </tr>`;
  }).join('');
  const target = (keepSelection && ACTIVE_DOMAIN && DOMAINS_CACHE.some(d => d.domain === ACTIVE_DOMAIN))
    ? ACTIVE_DOMAIN
    : DOMAINS_CACHE[0].domain;
  selectDomainDns(target);
  return res;
}

async function addDomains() {
  const raw = document.getElementById('domainsInput').value.trim();
  if (!raw) return;
  try {
    const res = await api('/domains', { method: 'POST', body: JSON.stringify({ domain: raw }) });
    document.getElementById('domainsInput').value = '';
    if (res.domains && res.domains[0] && res.domains[0].domain) {
      ACTIVE_DOMAIN = res.domains[0].domain.domain || '';
    }
    await refreshAll(true);
  } catch (err) {
    showSyncStatus('⚠ ' + (err.message || err), 'err', false);
  }
}
async function delDomain(dom) {
  try {
    await api('/domains?domain=' + encodeURIComponent(dom), { method: 'DELETE' });
    if (ACTIVE_DOMAIN === dom) ACTIVE_DOMAIN = '';
    await refreshAll(true);
  } catch (err) {
    showSyncStatus('⚠ ' + (err.message || err), 'err', false);
  }
}
async function generateRandomEmail() {
  try {
    const q = ACTIVE_DOMAIN ? ('?domain=' + encodeURIComponent(ACTIVE_DOMAIN)) : '';
    const res = await api('/new' + q);
    const el = document.getElementById('generatedEmail');
    el.style.display = 'inline-block';
    el.textContent = res.email || res.error || '';
  } catch (err) {
    showSyncStatus('⚠ ' + (err.message || err), 'err', false);
  }
}
async function saveServerCfg() {
  try {
    const public_server_ip = document.getElementById('cfgIp').value.trim();
    const smtp_hostname = document.getElementById('cfgHost').value.trim();
    const strict_domain_allowlist = document.getElementById('cfgStrict').checked;
    await api('/config', {
      method: 'POST',
      body: JSON.stringify({ public_server_ip, smtp_hostname, strict_domain_allowlist })
    });
    const hostHdr = document.getElementById('hdrHost');
    const ipHdr = document.getElementById('hdrIp');
    if (hostHdr && smtp_hostname) hostHdr.textContent = smtp_hostname;
    if (ipHdr && public_server_ip) ipHdr.textContent = public_server_ip;
    await refreshAll(true);
  } catch (err) {
    showSyncStatus('⚠ ' + (err.message || err), 'err', false);
  }
}
async function sendTestMail() {
  try {
    const domParam = ACTIVE_DOMAIN ? ('?domain=' + encodeURIComponent(ACTIVE_DOMAIN)) : '';
    const gen = await api('/new' + domParam);
    const target = gen.email || ('test@' + (ACTIVE_DOMAIN || 'example.com'));
    await api('/inbound', {
      method: 'POST',
      body: JSON.stringify({
        recipients: [target],
        from: 'Verify <noreply@service.test>',
        subject: 'Your verification code',
        text: 'Hello! Your OTP code is 749205. Confirm at https://service.test/verify?token=abc123xyz'
      })
    });
    await refreshAll(true);
  } catch (err) {
    showSyncStatus('⚠ ' + (err.message || err), 'err', false);
  }
}
async function loadEmails() {
  const f = document.getElementById('filterTo').value.trim();
  let q = '/mail?all=1&limit=30';
  if (f.includes('@')) q = '/mail?to=' + encodeURIComponent(f) + '&limit=30';
  else if (f) q = '/mail?domain=' + encodeURIComponent(f) + '&limit=30';
  const res = await api(q);
  const tbody = document.getElementById('emailsBody');
  if (!res.messages || res.messages.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" style="color:var(--muted)">No emails received yet.</td></tr>';
    return res;
  }
  tbody.innerHTML = res.messages.map(m => {
    const dt = new Date(m.received_at).toLocaleTimeString();
    const otpHtml = m.otp ? `<span class="otp-pill">${esc(m.otp)}</span>` : '-';
    const linkHtml = m.verify_link ? `<a href="${esc(m.verify_link)}" target="_blank" rel="noreferrer" style="color:var(--accent)">Open</a>` : '-';
    return `<tr>
      <td>${esc(dt)}</td>
      <td><code>${esc(m.to)}</code></td>
      <td>${esc(m.from)}</td>
      <td><a href="#mailDetail" data-action="inspect-mail" data-id="${esc(m.id)}" style="color:var(--text)">${esc(m.subject || '(no subject)')}</a></td>
      <td>${otpHtml}</td>
      <td>${linkHtml}</td>
      <td><button type="button" class="danger sm" data-action="del-mail" data-id="${esc(m.id)}">×</button></td>
    </tr>`;
  }).join('');
  return res;
}
async function inspectMail(id) {
  try {
    const res = await api('/mail?id=' + encodeURIComponent(id));
    const pre = document.getElementById('mailDetail');
    pre.style.display = 'block';
    pre.textContent = JSON.stringify(res.message, null, 2);
  } catch (err) {
    showSyncStatus('⚠ ' + (err.message || err), 'err', false);
  }
}
async function delMail(id) {
  try {
    await api('/mail?id=' + encodeURIComponent(id), { method: 'DELETE' });
    await refreshAll(true);
  } catch (err) {
    showSyncStatus('⚠ ' + (err.message || err), 'err', false);
  }
}

async function refreshAll(isManual) {
  if (REFRESH_IN_FLIGHT) return REFRESH_IN_FLIGHT;
  const btn = document.getElementById('refreshBtn');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '⏳ Refreshing...';
  }
  showSyncStatus('Syncing...', '', false);
  REFRESH_IN_FLIGHT = (async () => {
    try {
      await Promise.all([loadHealth(), loadDomains(true), loadEmails()]);
      const nowStr = new Date().toLocaleTimeString();
      showSyncStatus('✓ Synced ' + nowStr, 'ok', false);
      if (btn) {
        btn.disabled = false;
        if (isManual) {
          btn.textContent = '✓ Refreshed';
          setTimeout(() => { if (!REFRESH_IN_FLIGHT) btn.textContent = '↻ Refresh'; }, 750);
        } else {
          btn.textContent = '↻ Refresh';
        }
      }
    } catch (err) {
      if (!err || !String(err.message || '').includes('Session expired')) {
        showSyncStatus('⚠ ' + (err && err.message ? err.message : 'Refresh failed'), 'err', false);
      }
      if (btn) {
        btn.disabled = false;
        btn.textContent = '↻ Refresh';
      }
    } finally {
      REFRESH_IN_FLIGHT = null;
    }
  })();
  return REFRESH_IN_FLIGHT;
}

function toggleAutoRefresh() {
  const btn = document.getElementById('autoRefreshBtn');
  if (AUTO_REFRESH_TIMER) {
    clearInterval(AUTO_REFRESH_TIMER);
    AUTO_REFRESH_TIMER = null;
    if (btn) {
      btn.className = 'sec';
      btn.textContent = '⏱ Auto: Off';
    }
  } else {
    AUTO_REFRESH_TIMER = setInterval(() => {
      if (!document.hidden) refreshAll(false);
    }, 10000);
    if (btn) {
      btn.className = 'ok';
      btn.textContent = '⏱ Auto: 10s';
    }
    refreshAll(true);
  }
}

document.addEventListener('click', (ev) => {
  const raw = ev.target;
  const base = (raw && typeof raw.closest === 'function') ? raw : (raw && raw.parentElement);
  const el = (base && typeof base.closest === 'function') ? base.closest('[data-action]') : null;
  if (!el) return;
  const act = el.getAttribute('data-action');
  if (el.tagName === 'BUTTON' || el.tagName === 'A') ev.stopPropagation();
  if (act === 'show-dns') selectDomainDns(el.getAttribute('data-domain'));
  else if (act === 'test-dom') runDomainTest(el.getAttribute('data-domain'));
  else if (act === 'del-dom') delDomain(el.getAttribute('data-domain'));
  else if (act === 'copy') copyText(el.getAttribute('data-copy'), el);
  else if (act === 'inspect-mail') { ev.preventDefault(); inspectMail(el.getAttribute('data-id')); }
  else if (act === 'del-mail') delMail(el.getAttribute('data-id'));
  else if (act === 'refresh') refreshAll(true);
  else if (act === 'toggle-auto') toggleAutoRefresh();
  else if (act === 'add-domains') addDomains();
  else if (act === 'gen-email') generateRandomEmail();
  else if (act === 'save-cfg') saveServerCfg();
  else if (act === 'sim-mail') sendTestMail();
  else if (act === 'filter-mail') loadEmails().catch(e => showSyncStatus('⚠ ' + e.message, 'err', false));
  else if (act === 'clear-filter') {
    document.getElementById('filterTo').value = '';
    loadEmails().catch(e => showSyncStatus('⚠ ' + e.message, 'err', false));
  }
});

const filterInputEl = document.getElementById('filterTo');
if (filterInputEl) {
  filterInputEl.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      loadEmails().catch(e => showSyncStatus('⚠ ' + e.message, 'err', false));
    }
  });
}

refreshAll(false);
"##;

#[must_use]
pub fn render_dashboard_html(service: &EmailMultiDomainService) -> String {
    let cfg = service.get_config().unwrap_or_default();
    let smtp_port = service.active_smtp_port();
    let starttls = service.is_starttls_active();
    let version = html_escape(env!("CARGO_PKG_VERSION"));
    let host_esc = html_escape(&cfg.smtp_hostname);
    let ip_esc = html_escape(&cfg.public_server_ip);
    let strict_checked = if cfg.strict_domain_allowlist {
        " checked"
    } else {
        ""
    };
    let smtp_badge = if smtp_port > 0 {
        format!(
            "ESMTP :{smtp_port} (STARTTLS: {})",
            if starttls { "ON" } else { "OFF" }
        )
    } else if cfg.smtp_port > 0 {
        format!("Configured ESMTP :{}", cfg.smtp_port)
    } else {
        "Webhook / Gateway Mode (ESMTP port 0)".to_string()
    };
    let (domains_card, inbox_card) = DOMAINS_AND_INBOX_HTML;

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Email Multi-Domain Hub v{version}</title>
<style>{DASHBOARD_CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>📬 Multi-Domain Catch-All Email &amp; OTP Server <span class="badge">v{version}</span></h1>
      <div style="font-size:0.83rem;color:var(--muted);margin-top:4px">
        MX Host: <code id="hdrHost">{host_esc}</code> | Public IP: <code id="hdrIp">{ip_esc}</code>
      </div>
    </div>
    <div class="row">
      <span class="badge" id="smtpBadge">{smtp_badge}</span>
      <span class="badge" id="syncBadge">Syncing...</span>
      <button type="button" class="sec" id="autoRefreshBtn" data-action="toggle-auto">⏱ Auto: Off</button>
      <button type="button" class="sec" id="refreshBtn" data-action="refresh">↻ Refresh</button>
    </div>
  </header>
  <div class="grid">
{domains_card}
    <div class="card">
      <h2>⚡ DNS Config, Domain Diagnostics &amp; Server Settings</h2>
      <div class="row" style="margin-bottom:6px">
        <div style="flex:1"><label>Public Server IPv4</label><input id="cfgIp" value="{ip_esc}" placeholder="132.226.92.23"></div>
        <div style="flex:1"><label>Primary MX Hostname</label><input id="cfgHost" value="{host_esc}" placeholder="mail.kingkingone.dpdns.org"></div>
      </div>
      <div class="row" style="justify-content:space-between;margin-bottom:10px">
        <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;color:var(--text)">
          <input type="checkbox" id="cfgStrict"{strict_checked}> Strict Registered-Domains Only
        </label>
        <div class="row">
          <button type="button" class="sec sm" data-action="save-cfg">💾 Save Settings</button>
          <button type="button" class="sec sm" data-action="sim-mail">✉ Simulate Test OTP</button>
        </div>
      </div>
      <div class="dns-box" id="dnsConfigPanel">
        <div style="color:var(--muted);font-size:0.84rem">Click <strong>📋 DNS Config</strong> on any domain to view copyable MX/A records.</div>
      </div>
      <div class="test-box" id="testResultBox" style="display:none"></div>
    </div>
  </div>
{inbox_card}
</div>
<script>{DASHBOARD_JS}</script>
</body>
</html>"#
    )
}
