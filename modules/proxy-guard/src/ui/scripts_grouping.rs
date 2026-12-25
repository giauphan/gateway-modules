//! Dashboard Proxy Table Grouping JavaScript (`Group by Country` & `Group by Tags`).
//!
//! Clean Architecture: Presentation / Interface Adapters Layer.

pub(super) const GROUPING_JS: &str = r#"
function getProxyRowTags(tr) {
  return (tr?.dataset?.tags || '')
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}

function getProxyRowGroupKey(tr, mode) {
  if (mode === 'tag') {
    const tags = getProxyRowTags(tr);
    if (tags.length === 0) return '-';
    const activeTag = (document.getElementById('proxyTagFilter')?.value || 'all').trim();
    if (activeTag !== 'all' && activeTag !== '-') {
      const matched = tags.find((t) => t.toLowerCase() === activeTag.toLowerCase());
      if (matched) return matched;
    }
    return tags[0];
  }
  return (tr?.dataset?.country || '-').trim() || '-';
}

function formatGroupDisplayLabel(gKey, emptyTitle) {
  if (gKey === '-') return emptyTitle;
  if (String(gKey).startsWith('REGION:')) {
    return 'Region ' + String(gKey).slice(7) + ' (Region-Only · No Fixed Country)';
  }
  return gKey;
}

function syncGroupingButtons() {
  const cBtn = document.getElementById('groupByCountryBtn');
  if (cBtn) cBtn.classList.toggle('active', !!window.__groupByCountry);
  const tBtn = document.getElementById('groupByTagBtn');
  if (tBtn) tBtn.classList.toggle('active', !!window.__groupByTag);
}

function toggleGroupByCountry(btn) {
  window.__groupByCountry = !window.__groupByCountry;
  if (window.__groupByCountry) window.__groupByTag = false;
  if (btn && btn.id === 'groupByCountryBtn') btn.classList.toggle('active', window.__groupByCountry);
  syncGroupingButtons();
  filterProxies();
}

function toggleGroupByTag(btn) {
  window.__groupByTag = !window.__groupByTag;
  if (window.__groupByTag) window.__groupByCountry = false;
  if (btn && btn.id === 'groupByTagBtn') btn.classList.toggle('active', window.__groupByTag);
  syncGroupingButtons();
  filterProxies();
}

function toggleCountryGroupCollapse(ccKey) {
  window.__collapsedCountries[ccKey] = !window.__collapsedCountries[ccKey];
  filterProxies();
}

function toggleTagGroupCollapse(tagKey) {
  window.__collapsedTags[tagKey] = !window.__collapsedTags[tagKey];
  filterProxies();
}

function syncGroupCheckboxes(mode, chkSelector, datasetProp) {
  document.querySelectorAll(chkSelector).forEach((chk) => {
    const gKey = chk.dataset[datasetProp] || '-';
    const rowChks = Array.from(document.querySelectorAll('#proxies tbody tr[data-proxy-row]'))
      .filter((tr) => tr.dataset.filterMatch === '1' && getProxyRowGroupKey(tr, mode) === gKey)
      .map((tr) => tr.querySelector('.proxy-select-chk'))
      .filter(Boolean);
    const checkedCount = rowChks.filter((c) => c.checked).length;
    chk.checked = rowChks.length > 0 && checkedCount === rowChks.length;
    chk.indeterminate = checkedCount > 0 && checkedCount < rowChks.length;
  });
}

function syncCountryGroupCheckboxes() {
  syncGroupCheckboxes('country', '.country-group-chk', 'countryGroup');
}

function syncTagGroupCheckboxes() {
  syncGroupCheckboxes('tag', '.tag-group-chk', 'tagGroup');
}

function syncActiveGroupCheckboxes() {
  if (window.__groupByTag) {
    syncTagGroupCheckboxes();
  } else {
    syncCountryGroupCheckboxes();
  }
}

function toggleGroupSelection(mode, groupKey, checked) {
  document.querySelectorAll('#proxies tbody tr[data-proxy-row]').forEach((tr) => {
    if (tr.dataset.filterMatch !== '1') return;
    if (getProxyRowGroupKey(tr, mode) !== groupKey) return;
    const chk = tr.querySelector('.proxy-select-chk');
    if (chk) chk.checked = !!checked;
  });
  updateSelectedProxiesBar();
}

function toggleCountryGroupSelection(ccKey, checked) {
  toggleGroupSelection('country', ccKey, checked);
}

function toggleTagGroupSelection(tagKey, checked) {
  toggleGroupSelection('tag', tagKey, checked);
}

function applyCountryFilterToModule(cc) {
  if (!cc || cc === '-') return;
  window.__mpPinnedId = null;
  const ccEl = document.getElementById('mpFilterCountry');
  const regEl = document.getElementById('mpFilterRegion');
  if (String(cc).startsWith('REGION:')) {
    const reg = String(cc).slice(7);
    if (ccEl) ccEl.value = '';
    if (regEl) regEl.value = reg;
    if (typeof updateModuleProxyPreview === 'function') updateModuleProxyPreview();
    document.getElementById('module-proxy')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    showToast('Module Proxy filtered to region ' + reg + ' (no fixed country)', false);
    return;
  }
  if (ccEl) ccEl.value = cc;
  if (regEl) regEl.value = '';
  if (typeof updateModuleProxyPreview === 'function') updateModuleProxyPreview();
  document.getElementById('module-proxy')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  showToast('Module Proxy filtered to country ' + cc, false);
}

function focusTagGroup(tagKey) {
  const tagEl = document.getElementById('proxyTagFilter');
  if (!tagEl) return;
  const nextVal = tagEl.value === tagKey ? 'all' : tagKey;
  if (Array.from(tagEl.options).some((o) => o.value === nextVal)) {
    tagEl.value = nextVal;
  } else {
    tagEl.value = 'all';
  }
  filterProxies();
}

async function testProxyGroup(kindLabel, emptyLabel, groupKey, ids, btn) {
  const uniqueIds = Array.from(new Set((ids || []).filter((id) => typeof id === 'string' && id.trim().length > 0)));
  if (uniqueIds.length === 0) {
    showToast('No testable proxies in this ' + kindLabel.toLowerCase() + ' group', true);
    return;
  }
  const target_url = (document.getElementById('testTargetUrl')?.value || '').trim();
  const banner = document.getElementById('proxyTestResult');
  const labelText = formatGroupDisplayLabel(groupKey, emptyLabel);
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
    const msg = kindLabel + ' ' + labelText + ' Probe: ' + healthy + ' / ' + uniqueIds.length + ' proxies healthy';
    if (banner) {
      banner.style.display = 'block';
      banner.style.background = healthy > 0 ? 'rgba(63,185,80,0.12)' : 'rgba(248,81,73,0.12)';
      banner.style.color = healthy > 0 ? '#3fb950' : '#f85149';
      banner.textContent = msg;
    }
    showToast(msg, healthy === 0 && failed > 0);
    setTimeout(() => location.reload(), 900);
  } catch (err) {
    showToast(kindLabel + ' probe failed: ' + err, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig || '🧪 Test Group'; }
  }
}

async function testCountryGroup(ccKey, ids, btn) {
  return testProxyGroup('Country', 'Unspecified', ccKey, ids, btn);
}

async function testTagGroup(tagKey, ids, btn) {
  return testProxyGroup('Tag', 'Untagged', tagKey, ids, btn);
}

function renderGroupedProxyRows(tbody, rows, spec) {
  tbody.querySelectorAll('tr.country-group-row, tr.tag-group-row').forEach((el) => el.remove());
  rows.forEach((tr, idx) => {
    if (tr.dataset.origIdx === undefined) tr.dataset.origIdx = String(idx);
  });
  if (!spec.enabled) {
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
    const gKey = getProxyRowGroupKey(tr, spec.mode);
    if (!groups.has(gKey)) groups.set(gKey, []);
    groups.get(gKey).push(tr);
  });

  const sortedKeys = Array.from(groups.keys()).sort((a, b) => {
    if (a === '-') return 1;
    if (b === '-') return -1;
    const aReg = String(a).startsWith('REGION:');
    const bReg = String(b).startsWith('REGION:');
    if (aReg !== bReg) return aReg ? 1 : -1;
    return a.localeCompare(b);
  });

  sortedKeys.forEach((gKey) => {
    const items = groups.get(gKey) || [];
    const healthyCount = items.filter((r) => r.dataset.status === 'healthy').length;
    const collapsed = !!spec.collapsedMap[gKey];
    const groupIds = items
      .map((r) => r.querySelector('.proxy-select-chk')?.value || '')
      .filter((id) => id.length > 0);

    const headerRow = document.createElement('tr');
    headerRow.className = spec.rowClass;
    headerRow.dataset[spec.datasetProp] = gKey;
    const td = document.createElement('td');
    td.colSpan = 11;
    td.style.cssText = 'background:var(--surface-2);padding:7px 12px;border-bottom:1px solid var(--border);';

    const wrap = document.createElement('div');
    wrap.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;';

    const leftGroup = document.createElement('div');
    leftGroup.style.cssText = 'display:flex;align-items:center;gap:10px;';

    const grpChk = document.createElement('input');
    grpChk.type = 'checkbox';
    grpChk.className = spec.chkClass;
    grpChk.dataset[spec.datasetProp] = gKey;
    grpChk.title = 'Select all proxies in ' + formatGroupDisplayLabel(gKey, spec.emptyShort);
    grpChk.onclick = (ev) => ev.stopPropagation();
    grpChk.onchange = () => spec.onSelect(gKey, grpChk.checked);
    leftGroup.appendChild(grpChk);

    const left = document.createElement('button');
    left.type = 'button';
    left.style.cssText = 'background:transparent;border:0;color:var(--title);font-weight:600;font-size:13px;cursor:pointer;padding:0;display:flex;align-items:center;gap:8px;';
    left.onclick = () => spec.onCollapse(gKey);
    const labelText = formatGroupDisplayLabel(gKey, spec.emptyTitle);
    const icon = String(gKey).startsWith('REGION:') ? '🌐' : spec.icon;
    left.textContent = (collapsed ? '▸ ' : '▾ ') + icon + ' ' + labelText + ' (' + items.length + ' ' + (items.length === 1 ? 'proxy' : 'proxies') + ' · ' + healthyCount + ' healthy)';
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
      spec.onTest(gKey, groupIds, testBtn);
    };
    actions.appendChild(testBtn);

    if (spec.extraBtn) {
      const extra = spec.extraBtn(gKey);
      if (extra) actions.appendChild(extra);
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
  spec.onSyncCheckboxes();
}

function renderCountryGrouping(tbody, rows) {
  renderGroupedProxyRows(tbody, rows, {
    mode: 'country',
    enabled: !!window.__groupByCountry,
    rowClass: 'country-group-row',
    chkClass: 'country-group-chk',
    datasetProp: 'countryGroup',
    icon: '🌍',
    emptyShort: 'Unspecified',
    emptyTitle: 'Unspecified Country',
    collapsedMap: window.__collapsedCountries,
    onCollapse: toggleCountryGroupCollapse,
    onSelect: toggleCountryGroupSelection,
    onTest: testCountryGroup,
    onSyncCheckboxes: syncCountryGroupCheckboxes,
    extraBtn: (ccKey) => {
      if (ccKey === '-') return null;
      const useBtn = document.createElement('button');
      useBtn.type = 'button';
      useBtn.className = 'btn btn-secondary btn-sm';
      const isReg = String(ccKey).startsWith('REGION:');
      useBtn.textContent = isReg
        ? ('Use Region ' + String(ccKey).slice(7) + ' in Module Proxy')
        : ('Use ' + ccKey + ' in Module Proxy');
      useBtn.onclick = (ev) => {
        ev.stopPropagation();
        applyCountryFilterToModule(ccKey);
      };
      return useBtn;
    },
  });
}

function renderTagGrouping(tbody, rows) {
  renderGroupedProxyRows(tbody, rows, {
    mode: 'tag',
    enabled: !!window.__groupByTag,
    rowClass: 'tag-group-row',
    chkClass: 'tag-group-chk',
    datasetProp: 'tagGroup',
    icon: '🏷️',
    emptyShort: 'Untagged',
    emptyTitle: 'Untagged',
    collapsedMap: window.__collapsedTags,
    onCollapse: toggleTagGroupCollapse,
    onSelect: toggleTagGroupSelection,
    onTest: testTagGroup,
    onSyncCheckboxes: syncTagGroupCheckboxes,
    extraBtn: (tagKey) => {
      const filterBtn = document.createElement('button');
      filterBtn.type = 'button';
      filterBtn.className = 'btn btn-secondary btn-sm';
      const currentTag = (document.getElementById('proxyTagFilter')?.value || 'all').trim();
      filterBtn.textContent = currentTag === tagKey ? 'Show All Tags' : ('Filter ' + (tagKey === '-' ? 'Untagged' : tagKey));
      filterBtn.onclick = (ev) => {
        ev.stopPropagation();
        focusTagGroup(tagKey);
      };
      return filterBtn;
    },
  });
}
"#;
