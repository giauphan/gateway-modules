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
    closeEditProxyModal();
    if (typeof closeBatchEditModal === 'function') closeBatchEditModal();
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
  if (!domain) { showToast('Enter a domain (e.g. services.domain.example)', true); return; }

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

async function toggleSingleRule(id, nextEnabled) {
  try {
    const data = await postJson('/rules', { toggle_rules: [{ id, enabled: nextEnabled }] });
    if (data.status === 'ok') {
      showToast((nextEnabled ? 'Enabled ' : 'Paused ') + id, false);
      setTimeout(() => location.reload(), 350);
    } else {
      showToast('Rule update failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function removeSingleRule(id) {
  if (!id || !confirm('Remove custom rule ' + id + '?')) return;
  try {
    const data = await postJson('/rules', { remove_rule_ids: [id] });
    if (data.status === 'ok') {
      showToast('Removed rule ' + id, false);
      setTimeout(() => location.reload(), 350);
    } else {
      showToast('Remove failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function removeWhitelistDomain(domain) {
  if (!domain || !confirm('Remove whitelisted domain ' + domain + '?')) return;
  try {
    const data = await postJson('/rules', { remove_whitelist_domains: [domain] });
    if (data.status === 'ok') {
      showToast('Removed whitelist domain ' + domain, false);
      setTimeout(() => location.reload(), 350);
    } else {
      showToast('Remove failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function saveCostRate() {
  const rate = parseFloat(document.getElementById('costPerGbInput')?.value || '3.5');
  if (!Number.isFinite(rate) || rate < 0) { showToast('Enter a valid non-negative rate', true); return; }
  try {
    const data = await postJson('/rules', { cost_per_gb_usd: rate });
    showToast(data.status === 'ok' ? ('Saved rate: $' + rate.toFixed(2) + ' / GB') : ('Error: ' + data.error), data.status !== 'ok');
    if (data.status === 'ok') setTimeout(() => location.reload(), 400);
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function saveCacheSettings() {
  const ttl = parseInt(document.getElementById('cacheTtlInput')?.value || '900', 10);
  const max = parseInt(document.getElementById('cacheMaxInput')?.value || '1024', 10);
  if (!Number.isInteger(ttl) || ttl < 1 || !Number.isInteger(max) || max < 1) {
    showToast('Enter valid cache TTL and max entries', true);
    return;
  }
  try {
    const data = await postJson('/rules', { cache: { default_ttl_secs: ttl, max_entries: max } });
    showToast(data.status === 'ok' ? 'HTTP cache settings saved' : ('Error: ' + data.error), data.status !== 'ok');
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function clearHttpCache() {
  try {
    const data = await postJson('/cache/clear', {});
    showToast(data.status === 'ok' ? 'HTTP response cache cleared' : ('Error: ' + data.error), data.status !== 'ok');
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

function filterRules() {
  const q = (document.getElementById('ruleSearch')?.value || '').toLowerCase();
  document.querySelectorAll('#customRulesTable tbody tr[data-rule-row]').forEach((tr) => {
    tr.style.display = !q || tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  });
}

function saveProxyFilterState() {
  try {
    sessionStorage.setItem('pg_proxy_search', document.getElementById('proxySearch')?.value || '');
    sessionStorage.setItem('pg_proxy_pool', document.getElementById('proxyPoolFilter')?.value || 'all');
    sessionStorage.setItem('pg_proxy_country', document.getElementById('proxyCountryFilter')?.value || 'all');
    sessionStorage.setItem('pg_proxy_tag', document.getElementById('proxyTagFilter')?.value || 'all');
    sessionStorage.setItem('pg_proxy_status', window.__proxyStatusFilter || 'all');
    sessionStorage.setItem('pg_proxy_group_by_country', window.__groupByCountry ? '1' : '0');
    sessionStorage.setItem('pg_proxy_group_by_tag', window.__groupByTag ? '1' : '0');
  } catch (_) {}
}

window.__proxyStatusFilter = 'all';
window.__groupByCountry = true;
window.__groupByTag = false;
window.__collapsedCountries = {};
window.__collapsedTags = {};

function setProxyStatusFilter(status, btn) {
  window.__proxyStatusFilter = status || 'all';
  document.querySelectorAll('.proxy-status-chip').forEach((b) => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  filterProxies();
}

function filterProxies() {
  saveProxyFilterState();
  const q = (document.getElementById('proxySearch')?.value || '').trim().toLowerCase();
  const pool = (document.getElementById('proxyPoolFilter')?.value || 'all').toLowerCase();
  const country = (document.getElementById('proxyCountryFilter')?.value || 'all').toUpperCase();
  const tagFilter = (document.getElementById('proxyTagFilter')?.value || 'all').toLowerCase();
  const statusFilter = window.__proxyStatusFilter || 'all';
  const tbody = document.querySelector('#proxies tbody');
  const rows = Array.from(document.querySelectorAll('#proxies tbody tr[data-proxy-row]'));
  let visible = 0;
  rows.forEach((tr) => {
    const rowPool = (tr.dataset.pool || '').toLowerCase();
    const rowCountry = (tr.dataset.country || '-').toUpperCase();
    const rowTags = (tr.dataset.tags || '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
    const rowStatus = tr.dataset.status || '';
    const textOk = !q || tr.textContent.toLowerCase().includes(q);
    const poolOk = pool === 'all' || rowPool === pool;
    const countryOk = country === 'ALL' || rowCountry === country;
    const tagOk = tagFilter === 'all'
      || (tagFilter === '-' && rowTags.length === 0)
      || (tagFilter !== '-' && rowTags.includes(tagFilter));
    const statusOk = statusFilter === 'all'
      || (statusFilter === 'healthy' && rowStatus === 'healthy')
      || (statusFilter === 'issues' && rowStatus !== 'healthy');
    const show = textOk && poolOk && countryOk && tagOk && statusOk;
    tr.dataset.filterMatch = show ? '1' : '0';
    tr.style.display = show ? '' : 'none';
    if (show) visible += 1;
  });
  if (tbody && rows.length > 0) {
    if (window.__groupByTag) {
      renderTagGrouping(tbody, rows);
    } else {
      renderCountryGrouping(tbody, rows);
    }
  }
  const label = document.getElementById('proxyFilterCount');
  if (label) label.textContent = visible + ' shown';
}

async function testAllProxies(btn) {
  const target_url = (document.getElementById('testTargetUrl')?.value || '').trim();
  const banner = document.getElementById('proxyTestResult');
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Testing All...'; }
  try {
    const payload = target_url ? { target_url } : {};
    const data = await postJson('/proxies/test-all', payload);
    if (data.status === 'ok') {
      const msg = 'Batch Probe: ' + data.healthy_count + ' / ' + data.total_tested + ' enabled proxies healthy';
      if (banner) {
        banner.style.display = 'block';
        banner.style.background = data.healthy_count > 0 ? 'rgba(63,185,80,0.12)' : 'rgba(248,81,73,0.12)';
        banner.style.color = data.healthy_count > 0 ? '#3fb950' : '#f85149';
        banner.textContent = msg;
      }
      showToast(msg, data.healthy_count === 0 && data.total_tested > 0);
      if (data.total_tested > 0) setTimeout(() => location.reload(), 900);
    } else {
      showToast('Batch probe failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Batch probe error: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig || '🧪 Test All'; }
  }
}

async function restoreAllProxies() {
  try {
    const data = await postJson('/proxies/restore-all', {});
    if (data.status === 'ok') {
      showToast(data.message || 'Restored proxies', false);
      if ((data.restored_count || 0) > 0) setTimeout(() => location.reload(), 450);
    } else {
      showToast('Restore failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function setMetricsCheckpoint() {
  const label = prompt('Optional label for non-destructive RESI delta checkpoint:', 'window-check');
  if (label === null) return;
  try {
    const data = await postJson('/metrics/checkpoint', label.trim() ? { label: label.trim() } : {});
    if (data.status === 'ok') {
      showToast('Baseline checkpoint saved', false);
      setTimeout(() => location.reload(), 350);
    } else {
      showToast('Checkpoint failed: ' + (data.error || JSON.stringify(data)), true);
    }
  } catch (err) {
    showToast('Request failed: ' + err, true);
  }
}

async function clearMetricsCheckpoint() {
  try {
    const data = await postJson('/metrics/checkpoint', { clear: true });
    if (data.status === 'ok') {
      showToast('Metrics checkpoint cleared', false);
      setTimeout(() => location.reload(), 350);
    } else {
      showToast('Clear failed: ' + (data.error || JSON.stringify(data)), true);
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
        const isDisabledRow = tr.dataset.status === 'disabled';
        const threshold = parseInt(tr.dataset.unhealthyThreshold || '3', 10) || 3;
        const okEl = tr.querySelector('.success-count');
        const failEl = tr.querySelector('.fail-count');
        const statusTd = tr.querySelector('.status-cell') || (tr.cells && tr.cells[9]);
        if (isDisabledRow) {
          if (statusTd) {
            statusTd.textContent = '';
            const badge = document.createElement('span');
            badge.className = 'badge warn';
            badge.textContent = 'Disabled';
            statusTd.appendChild(badge);
            const noteDiv = document.createElement('div');
            noteDiv.style.cssText = 'margin-top:4px;max-width:260px;font-size:11px;white-space:normal;word-break:break-word;line-height:1.3;color:' + (r.ok ? '#3fb950' : '#f85149') + ';';
            noteDiv.textContent = r.ok
              ? ('Probe OK' + (r.exit_ip ? (' (' + r.exit_ip + ', ' + r.latency_ms + 'ms)') : (' (' + r.latency_ms + 'ms)')))
              : (r.error || 'Probe failed');
            statusTd.appendChild(noteDiv);
          }
        } else if (r.ok) {
          tr.dataset.status = 'healthy';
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
          tr.dataset.status = r.auth_error ? 'quarantined' : 'failing';
          const prevFails = parseInt((failEl && failEl.textContent) || '0', 10) || 0;
          const nextFails = prevFails + (r.auth_error ? threshold : 1);
          if (failEl) failEl.textContent = String(nextFails);
          if (statusTd) {
            statusTd.textContent = '';
            const badge = document.createElement('span');
            const isCircuitOpen = nextFails >= threshold;
            badge.className = 'badge ' + (r.auth_error ? 'quarantine' : (isCircuitOpen ? 'err' : 'warn'));
            badge.textContent = r.auth_error ? '407 Quarantined' : (isCircuitOpen ? 'Failing' : 'Recovering');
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

function saveLogFilterState() {
  try {
    sessionStorage.setItem('pg_log_search', document.getElementById('logSearch')?.value || '');
    sessionStorage.setItem('pg_log_action', window.__logActionFilter || 'all');
  } catch (_) {}
}

window.__logActionFilter = 'all';
function setLogActionFilter(action, btn) {
  window.__logActionFilter = action || 'all';
  document.querySelectorAll('.log-action-chip').forEach((b) => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  filterLogs();
}

function filterLogs() {
  saveLogFilterState();
  const q = (document.getElementById('logSearch')?.value || '').toLowerCase();
  const act = window.__logActionFilter || 'all';
  const rows = document.querySelectorAll('#logsTable tbody tr[data-log-row]');
  rows.forEach((tr) => {
    const textOk = !q || tr.textContent.toLowerCase().includes(q);
    const actOk = act === 'all' || tr.dataset.logAction === act;
    tr.style.display = (textOk && actOk) ? '' : 'none';
  });
}

function restoreFilterState() {
  try {
    const ps = sessionStorage.getItem('pg_proxy_search');
    const pp = sessionStorage.getItem('pg_proxy_pool');
    const pc = sessionStorage.getItem('pg_proxy_country');
    const pt = sessionStorage.getItem('pg_proxy_tag');
    const pst = sessionStorage.getItem('pg_proxy_status');
    const pgc = sessionStorage.getItem('pg_proxy_group_by_country');
    const pgt = sessionStorage.getItem('pg_proxy_group_by_tag');
    const ls = sessionStorage.getItem('pg_log_search');
    const la = sessionStorage.getItem('pg_log_action');

    const proxySearchEl = document.getElementById('proxySearch');
    if (proxySearchEl && ps !== null) proxySearchEl.value = ps;

    const poolEl = document.getElementById('proxyPoolFilter');
    if (poolEl && pp && Array.from(poolEl.options).some((o) => o.value === pp)) {
      poolEl.value = pp;
    }

    const ccEl = document.getElementById('proxyCountryFilter');
    if (ccEl && pc && Array.from(ccEl.options).some((o) => o.value === pc)) {
      ccEl.value = pc;
    }

    const tagEl = document.getElementById('proxyTagFilter');
    if (tagEl && pt && Array.from(tagEl.options).some((o) => o.value === pt)) {
      tagEl.value = pt;
    }

    if (pgt === '1') {
      window.__groupByTag = true;
      window.__groupByCountry = false;
    } else {
      window.__groupByTag = false;
      window.__groupByCountry = pgc !== '0';
    }
    const gBtn = document.getElementById('groupByCountryBtn');
    if (gBtn) gBtn.classList.toggle('active', window.__groupByCountry);
    const gtBtn = document.getElementById('groupByTagBtn');
    if (gtBtn) gtBtn.classList.toggle('active', window.__groupByTag);

    if (pst) {
      window.__proxyStatusFilter = pst;
      document.querySelectorAll('.proxy-status-chip').forEach((b) => {
        const match = (b.getAttribute('onclick') || '').includes("'" + pst + "'");
        b.classList.toggle('active', match);
      });
    }

    const logSearchEl = document.getElementById('logSearch');
    if (logSearchEl && ls !== null) logSearchEl.value = ls;

    if (la) {
      window.__logActionFilter = la;
      document.querySelectorAll('.log-action-chip').forEach((b) => {
        const match = (b.getAttribute('onclick') || '').includes("'" + la + "'");
        b.classList.toggle('active', match);
      });
    }
  } catch (_) {}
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
      const modalOpen = document.getElementById('editProxyModal')?.style.display === 'block'
        || document.getElementById('batchEditProxyModal')?.style.display === 'block';
      if (!modalOpen && activeTag !== 'INPUT' && activeTag !== 'TEXTAREA' && activeTag !== 'SELECT') {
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
restoreFilterState();
filterProxies();
filterLogs();
"#;
