//! Client-Side Dashboard JS for Mihomo & Gost Local Rotating Bridges.
//!
//! Includes a zero-recompression browser-side ZIP filter that strips oversized `mihomo/mihomo`
//! binaries out of `mihomo_backup.zip` (`23+ MB` -> `~1.1 MB` `config.yaml` + `clash-rules/*`)
//! before uploading over `stdio-stream` HTTP.

pub(super) const LOCAL_BRIDGE_JS: &str = r#"
function uint8ToBase64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function stripBinariesFromMihomoZip(buf) {
  const bytes = new Uint8Array(buf);
  const view = new DataView(buf);
  if (bytes.length < 22) return bytes;
  let eocd = -1;
  const minPos = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= minPos; i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return bytes;
  const cdSize = view.getUint32(eocd + 12, true);
  const cdOffset = view.getUint32(eocd + 16, true);
  if (cdOffset + cdSize > bytes.length) return bytes;

  const dec = new TextDecoder();
  const localParts = [];
  const cdParts = [];
  let localOffset = 0;
  let kept = 0;
  let pos = cdOffset;
  const cdEnd = cdOffset + cdSize;

  while (pos + 46 <= cdEnd && view.getUint32(pos, true) === 0x02014b50) {
    const compSize = view.getUint32(pos + 20, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const lfhOffset = view.getUint32(pos + 42, true);
    const cdEntryLen = 46 + nameLen + extraLen + commentLen;
    const rawName = dec.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    const norm = rawName.replace(/^\/+/, '').replace(/^mihomo\//, '').toLowerCase();
    const allow = norm === 'config.yaml' || norm === 'config.yml'
      || (norm.startsWith('clash-rules/') && (norm.endsWith('.txt') || norm.endsWith('.yaml') || norm.endsWith('.mrs')));

    if (allow && lfhOffset + 30 <= bytes.length && view.getUint32(lfhOffset, true) === 0x04034b50) {
      const lfhNameLen = view.getUint16(lfhOffset + 26, true);
      const lfhExtraLen = view.getUint16(lfhOffset + 28, true);
      const lfhTotal = 30 + lfhNameLen + lfhExtraLen + compSize;
      if (lfhOffset + lfhTotal <= bytes.length) {
        const lfhSlice = bytes.slice(lfhOffset, lfhOffset + lfhTotal);
        const cdSlice = bytes.slice(pos, pos + cdEntryLen);
        new DataView(cdSlice.buffer).setUint32(42, localOffset, true);
        localParts.push(lfhSlice);
        cdParts.push(cdSlice);
        localOffset += lfhSlice.length;
        kept++;
      }
    }
    pos += cdEntryLen;
  }

  if (kept === 0) return bytes;
  const cdTotal = cdParts.reduce((a, b) => a + b.length, 0);
  const eocdOut = new Uint8Array(22);
  const ev = new DataView(eocdOut.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, kept, true);
  ev.setUint16(10, kept, true);
  ev.setUint32(12, cdTotal, true);
  ev.setUint32(16, localOffset, true);

  const out = new Uint8Array(localOffset + cdTotal + 22);
  let cursor = 0;
  for (const p of localParts) { out.set(p, cursor); cursor += p.length; }
  for (const p of cdParts) { out.set(p, cursor); cursor += p.length; }
  out.set(eocdOut, cursor);
  return out;
}

function showLocalBridgeOutput(text, isErr) {
  const el = document.getElementById('localBridgeResult');
  if (!el) return;
  el.style.display = 'block';
  el.style.color = isErr ? '#f85149' : '#c9d1d9';
  el.textContent = text;
}

async function applyMihomoBridge(externalOnly, btn) {
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Applying...'; }
  try {
    const payload = {
      external_only: !!externalOnly,
      mixed_port: parseInt(document.getElementById('mihomoMixedPort')?.value || '7890', 10) || 7890,
      per_node_base_port: parseInt(document.getElementById('mihomoBasePort')?.value || '27901', 10) || 27901,
      register_mode: externalOnly ? 'rotating_port' : (document.getElementById('mihomoRegMode')?.value || 'per_node'),
      pool_name: (document.getElementById('mihomoPoolName')?.value || 'static_ip').trim(),
      round_robin_group: !!document.getElementById('mihomoRoundRobinChk')?.checked,
      deduplicate_by_ip: !!document.getElementById('mihomoDedupChk')?.checked,
      start_daemon: externalOnly ? false : !!document.getElementById('mihomoStartDaemonChk')?.checked,
    };
    const subUrl = (document.getElementById('mihomoSubUrl')?.value || '').trim();
    const workDir = (document.getElementById('mihomoWorkDir')?.value || '').trim();
    const inlineYaml = (document.getElementById('mihomoInlineYaml')?.value || '').trim();
    const zipInput = document.getElementById('mihomoZipFile');
    if (workDir) payload.work_dir = workDir;
    if (!externalOnly) {
      if (zipInput && zipInput.files && zipInput.files[0]) {
        const rawBuf = await zipInput.files[0].arrayBuffer();
        const slimZip = stripBinariesFromMihomoZip(rawBuf);
        payload.zip_base64 = uint8ToBase64(slimZip);
      } else if (inlineYaml) {
        payload.config_yaml = inlineYaml;
      } else if (subUrl) {
        payload.subscription_url = subUrl;
      }
    }
    const resp = await fetch(API_BASE + '/bridges/mihomo/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    const opt = data.yaml_optimization;
    const sync = data.pool_sync || {};
    let msg = '✅ Mihomo applied (127.0.0.1:' + data.mixed_port + ', listening=' + data.port_listening + ')';
    if (opt) {
      msg += '\n• Nodes parsed: ' + opt.total_nodes_parsed + ' -> ' + opt.unique_nodes_count + ' unique';
      if (opt.duplicate_nodes_removed?.length) {
        msg += ' (filtered duplicates: ' + opt.duplicate_nodes_removed.join(', ') + ')';
      }
      if (opt.primary_group_converted) {
        msg += '\n• Group converted to load-balance round-robin: ' + opt.primary_group_converted;
      }
    }
    msg += '\n• Pool synced (' + (sync.register_mode || 'none') + ' -> ' + (sync.pool_name || 'static_ip') + '): '
      + ((sync.added_or_updated_ids || []).length) + ' proxy endpoint(s)';
    showLocalBridgeOutput(msg, false);
    showToast('Mihomo bridge synced (' + ((sync.added_or_updated_ids || []).length) + ' proxies)', false);
    setTimeout(() => location.reload(), 1200);
  } catch (e) {
    showLocalBridgeOutput('❌ Mihomo Error: ' + e.message, true);
    showToast('Mihomo apply failed: ' + e.message, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function applyGostBridge(externalOnly, btn) {
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Applying...'; }
  try {
    const payload = {
      external_only: !!externalOnly,
      port: parseInt(document.getElementById('gostPort')?.value || '1080', 10) || 1080,
      pool_name: (document.getElementById('gostPoolName')?.value || 'static_ip').trim(),
      start_daemon: externalOnly ? false : !!document.getElementById('gostStartDaemonChk')?.checked,
    };
    const cfgPath = (document.getElementById('gostConfigPath')?.value || '').trim();
    const inlineYaml = (document.getElementById('gostInlineYaml')?.value || '').trim();
    if (cfgPath) payload.config_path = cfgPath;
    if (!externalOnly && inlineYaml) payload.config_yaml = inlineYaml;
    const resp = await fetch(API_BASE + '/bridges/gost/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    let msg = '✅ Gost applied (127.0.0.1:' + data.listen_port + ', listening=' + data.port_listening + ')';
    if (data.gost_summary) {
      msg += '\n• Upstream nodes in gost.yaml: ' + data.gost_summary.upstream_nodes_count;
    }
    showLocalBridgeOutput(msg, false);
    showToast('Gost bridge synced on :' + data.listen_port, false);
    setTimeout(() => location.reload(), 1200);
  } catch (e) {
    showLocalBridgeOutput('❌ Gost Error: ' + e.message, true);
    showToast('Gost apply failed: ' + e.message, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function testLocalBridgeRotation(bridge, btn) {
  const orig = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Probing 3x...'; }
  try {
    const port = bridge === 'gost'
      ? (parseInt(document.getElementById('gostPort')?.value || '1080', 10) || 1080)
      : (parseInt(document.getElementById('mihomoMixedPort')?.value || '7890', 10) || 7890);
    const resp = await fetch(API_BASE + '/bridges/test-rotation', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bridge, port, samples: 3 }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    const rep = data.report;
    const lines = [
      '🧪 Rotation Check via ' + rep.proxy_url + ' -> ' + rep.target_url,
      'Unique Exit IPs: ' + rep.unique_exit_ips.length + ' / ' + rep.total_probes + (rep.rotating_confirmed ? ' (ROTATION OK ✅)' : ' (single/failed ⚠️)'),
    ];
    for (const s of (rep.samples || [])) {
      lines.push('  Lan ' + s.attempt + ': ' + (s.ok ? (s.exit_ip || 'OK') : ('FAIL (' + (s.error || 'err') + ')')) + ' [' + s.latency_ms + ' ms]');
    }
    showLocalBridgeOutput(lines.join('\n'), rep.success_count === 0);
  } catch (e) {
    showLocalBridgeOutput('❌ Rotation Test Error: ' + e.message, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
}

async function stopLocalBridge(bridge, btn) {
  const removePool = confirm('Stop ' + bridge + ' daemon?\n\nClick OK to also remove its managed 127.0.0.1 entries from Proxy Guard pool (or Cancel to abort).');
  if (!removePool) return;
  if (btn) btn.disabled = true;
  try {
    const resp = await fetch(API_BASE + '/bridges/' + bridge + '/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ remove_from_pool: true }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    showToast('Stopped ' + bridge + ' (' + (data.removed_proxy_ids || []).length + ' removed)', false);
    setTimeout(() => location.reload(), 700);
  } catch (e) {
    showToast('Stop failed: ' + e.message, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}
"#;
