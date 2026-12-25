//! Client-side interactive JavaScript for the Daily News dashboard.
//!
//! Clean Architecture Layer: Presentation / Interface Adapters.

pub const DASHBOARD_JS: &str = r#"
function getApiEndpoint(subpath) {
  const p = window.location.pathname;
  if (p.includes('/custom/daily-news')) {
    return '/custom/daily-news' + subpath;
  }
  if (p.includes('/modules/daily-news')) {
    return '/modules/daily-news' + subpath;
  }
  return subpath;
}

function showToast(msg, isError) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.className = 'show ' + (isError ? 'err' : 'ok');
  clearTimeout(window.__dnToastTimer);
  window.__dnToastTimer = setTimeout(() => { el.className = ''; }, 3400);
}

function loadCandidatesMap() {
  const el = document.getElementById('candidatesData');
  if (!el) return new Map();
  try {
    const arr = JSON.parse(el.textContent || '[]');
    const map = new Map();
    arr.forEach((c) => { if (c && c.candidate_id) map.set(c.candidate_id, c); });
    return map;
  } catch (_) {
    return new Map();
  }
}

window.__dnCandidates = loadCandidatesMap();
window.__dnReadinessFilter = 'ALL';

function setReadinessFilter(val, btn) {
  window.__dnReadinessFilter = val || 'ALL';
  document.querySelectorAll('.readiness-chip').forEach((b) => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  filterAndSortCandidates();
}

function filterAndSortCandidates() {
  const q = (document.getElementById('candSearch')?.value || '').trim().toLowerCase();
  const topic = (document.getElementById('topicFilter')?.value || 'ALL').toLowerCase();
  const readinessFilter = window.__dnReadinessFilter || 'ALL';
  const sortMode = document.getElementById('sortSelect')?.value || 'score';
  const tbody = document.getElementById('candidatesTbody');
  if (!tbody) return;

  const rows = Array.from(tbody.querySelectorAll('tr[data-cand-row]'));
  rows.sort((a, b) => {
    if (sortMode === 'freshness') {
      return parseFloat(b.dataset.freshness || '0') - parseFloat(a.dataset.freshness || '0');
    }
    if (sortMode === 'published') {
      return (b.dataset.published || '').localeCompare(a.dataset.published || '');
    }
    if (sortMode === 'publisher') {
      return (a.dataset.publisher || '').localeCompare(b.dataset.publisher || '');
    }
    return parseFloat(b.dataset.score || '0') - parseFloat(a.dataset.score || '0');
  });

  let visible = 0;
  rows.forEach((tr) => {
    const rowTopic = (tr.dataset.topic || '').toLowerCase();
    const rowReadiness = tr.dataset.readiness || '';
    const textMatch = !q || tr.textContent.toLowerCase().includes(q);
    const topicMatch = topic === 'all' || rowTopic === topic;
    const readyMatch = readinessFilter === 'ALL'
      || (readinessFilter === 'VIDEO_READY' && rowReadiness === 'VIDEO_READY')
      || (readinessFilter === 'NEEDS_WORK' && rowReadiness !== 'VIDEO_READY');
    const show = textMatch && topicMatch && readyMatch;
    tr.style.display = show ? '' : 'none';
    if (show) {
      visible += 1;
      if (tr.cells[0]) tr.cells[0].textContent = String(visible);
    }
    tbody.appendChild(tr);
  });

  const countLabel = document.getElementById('visibleCountLabel');
  if (countLabel) countLabel.textContent = visible + ' shown';
}

async function postJson(subpath, payload) {
  const res = await fetch(getApiEndpoint(subpath), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || {})
  });
  return { ok: res.ok, status: res.status, data: await res.json() };
}

async function runDiscovery(btn) {
  const topicsRaw = (document.getElementById('discoverTopics')?.value || '').trim();
  const sourcesRaw = (document.getElementById('discoverSources')?.value || '').trim();
  const limit = parseInt(document.getElementById('discoverLimit')?.value || '15', 10) || 15;
  const banner = document.getElementById('discoverBanner');
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Discovering...'; }
  try {
    const payload = { limit: Math.min(Math.max(limit, 1), 50) };
    if (topicsRaw) payload.topics = topicsRaw.split(',').map((s) => s.trim()).filter(Boolean);
    if (sourcesRaw) payload.sources = sourcesRaw.split(',').map((s) => s.trim()).filter(Boolean);
    const { ok, data } = await postJson('/api/v1/discover', payload);
    if (banner) {
      banner.style.display = 'block';
      banner.textContent = ok
        ? ('Discovery finished (' + (data.tier || 'tier') + '): ' + (data.count || 0) + ' candidate(s) — ' + (data.status || 'OK'))
        : ('Discovery error: ' + (data.reason || data.error || 'Request failed'));
    }
    showToast(ok ? ('Discovered ' + (data.count || 0) + ' candidates') : 'Discovery failed', !ok);
    if (ok && (data.count || 0) > 0) {
      setTimeout(() => location.reload(), 650);
    }
  } catch (err) {
    showToast('Discovery failed: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig || '⚡ Run Discovery'; }
  }
}

function appendAxisBar(container, label, value) {
  const pct = Math.min(Math.max((Number(value) || 0) * 100, 0), 100);
  const row = document.createElement('div');
  row.style.marginBottom = '8px';
  const head = document.createElement('div');
  head.className = 'bar-head';
  const lSpan = document.createElement('span');
  lSpan.textContent = label;
  const vStrong = document.createElement('strong');
  vStrong.textContent = (Number(value) || 0).toFixed(2);
  head.appendChild(lSpan);
  head.appendChild(vStrong);
  const track = document.createElement('div');
  track.className = 'bar-track';
  const fill = document.createElement('div');
  fill.className = 'bar-fill';
  fill.style.width = pct.toFixed(1) + '%';
  fill.style.background = 'linear-gradient(90deg,#0ea5e9,#22c55e)';
  track.appendChild(fill);
  row.appendChild(head);
  row.appendChild(track);
  container.appendChild(row);
}

function getInspectorFocusable(drawer) {
  if (!drawer) return [];
  return Array.from(
    drawer.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')
  ).filter((el) => el.offsetParent !== null || el.getClientRects().length > 0);
}

function renderInspectorBody(cand) {
  document.getElementById('inspTitle').textContent = cand.title || cand.candidate_id || 'Candidate Inspector';
  document.getElementById('inspMeta').textContent = (cand.publisher || '') + ' · ' + (cand.published_at_utc || '') + ' · ' + (cand.topic_family || 'unclassified');
  const link = document.getElementById('inspUrl');
  if (link) {
    const safeHref = /^https?:\/\//i.test(cand.canonical_url || '') ? cand.canonical_url : '#';
    link.href = safeHref;
    link.textContent = cand.canonical_url || '';
  }

  const axesBox = document.getElementById('inspAxes');
  if (axesBox) {
    axesBox.textContent = '';
    const axes = (cand.scoring && cand.scoring.axes) || {};
    appendAxisBar(axesBox, 'Freshness (30%)', axes.freshness);
    appendAxisBar(axesBox, 'Publisher Authority (20%)', axes.publisher_authority);
    appendAxisBar(axesBox, 'Fact Density (20%)', axes.fact_density);
    appendAxisBar(axesBox, 'Visual Potential (15%)', axes.visual_potential);
    appendAxisBar(axesBox, 'Audience Interest (10%)', axes.audience_interest);
    appendAxisBar(axesBox, 'Feasibility (5%)', axes.feasibility);
  }

  const readinessBox = document.getElementById('inspReadiness');
  if (readinessBox) {
    const rr = cand.research_readiness || {};
    const status = rr.status || 'DISCOVERED';
    const missing = (rr.missing_fields || []).join(', ') || 'none';
    const reasons = (rr.reasons || []).join(' | ') || 'Not yet verified';
    const claimsCount = (cand.claims || []).length;
    const visualsCount = (cand.visual_evidence || []).length;
    readinessBox.textContent = 'Status: ' + status + '\nClaims: ' + claimsCount + ' · Visuals: ' + visualsCount + '\nMissing: ' + missing + '\nReason: ' + reasons;
  }

  const snapBtn = document.getElementById('inspLoadSnapBtn');
  const sha = cand.primary_source && cand.primary_source.snapshot_sha256;
  if (snapBtn) {
    snapBtn.style.display = sha ? 'inline-block' : 'none';
    snapBtn.dataset.sha = sha || '';
  }
}

function syncRowFromCandidate(cand) {
  if (!cand || !cand.candidate_id) return;
  const rows = document.querySelectorAll('tr[data-cand-row="1"]');
  const row = Array.from(rows).find((r) => r.dataset.cid === cand.candidate_id);
  if (!row) return;
  const status = (cand.research_readiness && cand.research_readiness.status) || 'DISCOVERED';
  const normalized = (status === 'VIDEO_READY' || status === 'DISCOVERED') ? status : 'NEEDS_WORK';
  row.dataset.readiness = normalized;
  const badge = row.querySelector('td:nth-child(5) .badge');
  if (badge) {
    badge.className = 'badge ' + (status === 'VIDEO_READY' ? 'badge-ready' : (status === 'DISCOVERED' ? 'badge-discovered' : 'badge-needs'));
    badge.textContent = status === 'VIDEO_READY' ? 'VIDEO_READY' : (status === 'DISCOVERED' ? 'DISCOVERED' : status);
  }
}

function openInspector(cid) {
  const cand = window.__dnCandidates.get(cid);
  const backdrop = document.getElementById('inspectorBackdrop');
  if (!cand || !backdrop) return;
  if (!backdrop.classList.contains('open')) {
    window.__dnPrevFocus = document.activeElement;
  }
  window.__dnActiveCid = cid;
  window.__dnOpSeq = (window.__dnOpSeq || 0) + 1;

  renderInspectorBody(cand);
  const outputBox = document.getElementById('inspActionOutput');
  if (outputBox) outputBox.textContent = cand.summary || cand.description || 'Select an action above to verify readiness, enrich source, or inspect discussion.';

  backdrop.classList.add('open');
  const drawer = backdrop.querySelector('.drawer');
  const focusables = getInspectorFocusable(drawer);
  if (focusables.length > 0 && typeof focusables[0].focus === 'function') {
    focusables[0].focus();
  }
}

function closeInspector() {
  const backdrop = document.getElementById('inspectorBackdrop');
  if (!backdrop) return;
  backdrop.classList.remove('open');
  window.__dnActiveCid = null;
  window.__dnOpSeq = (window.__dnOpSeq || 0) + 1;
  const prev = window.__dnPrevFocus;
  window.__dnPrevFocus = null;
  if (prev && typeof prev.focus === 'function' && document.contains(prev)) {
    prev.focus();
  }
}

async function runInspectorAction(action) {
  const actionCid = window.__dnActiveCid;
  if (!actionCid) return;
  const mySeq = (window.__dnOpSeq = (window.__dnOpSeq || 0) + 1);
  const cand = window.__dnCandidates.get(actionCid);
  const out = document.getElementById('inspActionOutput');
  if (out) out.textContent = 'Running ' + action + '...';
  try {
    let res;
    if (action === 'verify') {
      res = await postJson('/api/v1/verify-research-readiness', { candidate_id: actionCid });
    } else if (action === 'enrich') {
      res = await postJson('/api/v1/enrich-candidate', { candidate_id: actionCid });
    } else if (action === 'discussion') {
      const target = (cand && (cand.discussion_url || cand.canonical_url)) || actionCid;
      res = await postJson('/api/v1/discussion', { url: target, limit: 15 });
    } else if (action === 'consume') {
      res = await postJson('/api/v1/consume', { candidate_id: actionCid });
    } else if (action === 'snapshot') {
      const sha = document.getElementById('inspLoadSnapBtn')?.dataset.sha;
      res = await postJson('/api/v1/evidence', { sha256: sha });
    } else {
      return;
    }
    if (mySeq !== window.__dnOpSeq || window.__dnActiveCid !== actionCid) return;
    if (action === 'enrich' && res.ok && res.data && res.data.candidate) {
      window.__dnCandidates.set(actionCid, res.data.candidate);
      renderInspectorBody(res.data.candidate);
      syncRowFromCandidate(res.data.candidate);
    }
    if (out) out.textContent = JSON.stringify(res.data, null, 2);
    showToast(res.ok ? ('Action ' + action + ' succeeded') : ('Action ' + action + ' failed'), !res.ok);
    if (action === 'consume' && res.ok) {
      setTimeout(() => location.reload(), 600);
    }
  } catch (err) {
    if (mySeq !== window.__dnOpSeq || window.__dnActiveCid !== actionCid) return;
    if (out) out.textContent = 'Error: ' + err;
    showToast('Action failed: ' + err, true);
  }
}

function copyActiveCandidateId() {
  const cid = window.__dnActiveCid;
  if (!cid || !navigator.clipboard) return;
  navigator.clipboard.writeText(cid).then(() => showToast('Copied ' + cid, false));
}

async function saveConfig(btn) {
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = 'Saving...'; }
  try {
    const payload = {
      newsnow_url: document.getElementById('cfgNewsNowUrl')?.value.trim(),
      freshness_window_hours: parseFloat(document.getElementById('cfgFreshness')?.value || '48'),
      max_age_days: parseInt(document.getElementById('cfgMaxAge')?.value || '7', 10),
      default_sources: document.getElementById('cfgDefaultSources')?.value.trim(),
      reddit_subreddits: document.getElementById('cfgSubreddits')?.value.trim(),
      redis_url: document.getElementById('cfgRedisUrl')?.value.trim(),
      redis_key: document.getElementById('cfgRedisKey')?.value.trim(),
      redis_type: document.getElementById('cfgRedisType')?.value,
      require_latest_news: !!document.getElementById('cfgRequireLatest')?.checked,
      reddit_enabled: !!document.getElementById('cfgRedditEnabled')?.checked,
      redis_enabled: !!document.getElementById('cfgRedisEnabled')?.checked
    };
    const { ok, data } = await postJson('/api/v1/config', payload);
    showToast(ok ? 'Configuration saved!' : ('Save failed: ' + (data.error || 'Invalid input')), !ok);
  } catch (err) {
    showToast('Config error: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig || 'Save Configuration'; }
  }
}

function exportCandidatesJson() {
  const arr = Array.from(window.__dnCandidates.values());
  const blob = new Blob([JSON.stringify(arr, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'daily-news-candidates.json';
  a.click();
  URL.revokeObjectURL(url);
  showToast('Exported ' + arr.length + ' candidates', false);
}

function initAutoRefresh() {
  const enabled = localStorage.getItem('dn_auto_refresh') === '1';
  const btn = document.getElementById('autoRefreshBtn');
  if (btn) btn.textContent = enabled ? '⏱️ Auto: ON' : '⏱️ Auto: OFF';
  if (enabled) {
    window.__dnRefreshTimer = setInterval(() => {
      const tag = document.activeElement?.tagName;
      const openDrawer = document.getElementById('inspectorBackdrop')?.classList.contains('open');
      if (!openDrawer && tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') {
        location.reload();
      }
    }, 30000);
  }
}

function toggleAutoRefresh() {
  const next = localStorage.getItem('dn_auto_refresh') !== '1';
  localStorage.setItem('dn_auto_refresh', next ? '1' : '0');
  showToast('Auto-refresh ' + (next ? 'enabled (30s)' : 'disabled'), false);
  setTimeout(() => location.reload(), 300);
}

document.addEventListener('keydown', (e) => {
  const backdrop = document.getElementById('inspectorBackdrop');
  if (!backdrop || !backdrop.classList.contains('open')) return;
  if (e.key === 'Escape') {
    e.preventDefault();
    closeInspector();
    return;
  }
  if (e.key === 'Tab') {
    const focusables = getInspectorFocusable(backdrop.querySelector('.drawer'));
    if (focusables.length === 0) {
      e.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey) {
      if (document.activeElement === first || !backdrop.contains(document.activeElement)) {
        e.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !backdrop.contains(document.activeElement)) {
      e.preventDefault();
      first.focus();
    }
  }
});

initAutoRefresh();
filterAndSortCandidates();
"#;
