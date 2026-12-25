//! Zero-dialog client state machine for multi-Drive OAuth login, quota alerts, 0-byte drain, and uploads.

pub const CONSOLE_JS: &str = r##"
let STATE = {
  accounts: [], folders: [], files: [], alerts: [], pool: null,
  activeFolder: "", oauthState: "", oauthUrl: "", confirmDel: {}, filterText: ""
};

function getAdminToken() { return sessionStorage.getItem("cds_admin_token") || ""; }
function saveAdminToken(v) { sessionStorage.setItem("cds_admin_token", (v || "").trim()); }

function stopOAuthPoll() {
  if (window._oauthPoll) {
    clearInterval(window._oauthPoll);
    window._oauthPoll = null;
  }
}

function showToast(msg, isErr) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.borderColor = isErr ? "var(--danger)" : "var(--ok)";
  el.classList.remove("hidden");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add("hidden"), 3400);
}

async function apiCall(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  const tok = getAdminToken();
  if (tok) headers["X-Admin-Token"] = tok;
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.json);
  }
  const resp = await fetch(BASE_NS + path, Object.assign({}, opts, { headers }));
  const data = await resp.json().catch(() => ({ ok: false, error: "HTTP " + resp.status }));
  if (!resp.ok || data.ok === false) throw new Error(data.error || ("HTTP " + resp.status));
  return data;
}

function fmtBytes(b) {
  const n = Number(b || 0);
  if (n >= 1099511627776) return (n / 1099511627776).toFixed(2) + " TB";
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GB";
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
  return n + " B";
}

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

function safeHttpUrl(u) {
  const s = String(u == null ? "" : u).trim();
  return /^https?:\/\//i.test(s) ? s : "";
}

function switchView(view) {
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.view === view));
  document.querySelectorAll("[data-pane]").forEach(sec => {
    const p = sec.dataset.pane;
    const show = (view === "overview" && (p === "overview" || p === "files")) || p === view;
    sec.classList.toggle("hidden", !show);
  });
}

function toggleTheme() {
  const root = document.documentElement;
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  document.getElementById("theme-btn").textContent = next === "dark" ? "Light Mode" : "Dark Mode";
}

function toggleBlur(id) {
  document.getElementById(id).classList.toggle("revealed");
}

function openLoginModal() { document.getElementById("login-modal").classList.remove("hidden"); }
function closeLoginModal() {
  stopOAuthPoll();
  document.getElementById("login-modal").classList.add("hidden");
}

function switchLoginMode(mode) {
  document.getElementById("seg-oauth").classList.toggle("active", mode === "oauth");
  document.getElementById("seg-token").classList.toggle("active", mode === "token");
  document.getElementById("pane-oauth").classList.toggle("hidden", mode !== "oauth");
  document.getElementById("pane-token").classList.toggle("hidden", mode !== "token");
}

async function refreshState() {
  try {
    const [statsRes, accRes, vfRes, cfgRes] = await Promise.all([
      apiCall("/storage/stats"),
      apiCall("/accounts"),
      apiCall("/folders"),
      apiCall("/config")
    ]);
    STATE.pool = statsRes.pool;
    STATE.accounts = accRes.accounts || [];
    STATE.alerts = accRes.quota_alerts || [];
    STATE.folders = vfRes.folders || [];
    renderOverview(cfgRes.config);
    await loadFiles();
  } catch (e) { showToast(e.message, true); }
}

async function loadFiles() {
  const qs = new URLSearchParams();
  if (STATE.activeFolder) qs.set("folder_path", STATE.activeFolder);
  if (STATE.filterText) qs.set("query", STATE.filterText);
  const res = await apiCall("/files?" + qs.toString());
  STATE.files = res.files || [];
  renderFiles();
}

function renderAlerts() {
  const box = document.getElementById("quota-alerts-box");
  if (!STATE.alerts || STATE.alerts.length === 0) {
    box.classList.add("hidden");
    box.innerHTML = "";
    return;
  }
  box.classList.remove("hidden");
  box.innerHTML = STATE.alerts.map(al => {
    const evac = al.auto_evacuated_files > 0
      ? ` &middot; Auto-evacuated ${al.auto_evacuated_files} file(s) (${fmtBytes(al.auto_evacuated_bytes)})`
      : "";
    const arm = STATE.confirmDel["drain:" + al.account_id];
    return `<div class="alert-row">
      <div><span class="dot dot-warn"></span> <strong>Quota Downgrade Detected:</strong> <code>${esc(al.email)}</code> dropped from <strong>${fmtBytes(al.previous_limit_bytes)}</strong> to <strong>${fmtBytes(al.new_limit_bytes)}</strong> (Used: ${fmtBytes(al.usage_bytes)})${evac}</div>
      <div class="row-gap">
        <button type="button" class="btn ${arm ? "btn-danger" : "btn-warn"} btn-sm" data-acc="${esc(al.account_id)}" onclick="drainAcc(this.dataset.acc)">${arm ? "Confirm Drain 0 B" : "Drain Account (0 B)"}</button>
        <button type="button" class="btn btn-ghost btn-sm" data-acc="${esc(al.account_id)}" onclick="dismissAlert(this.dataset.acc)">Dismiss</button>
      </div>
    </div>`;
  }).join("");
}

function renderOverview(cfg) {
  renderAlerts();
  const p = STATE.pool || {};
  document.getElementById("hero-free").textContent = fmtBytes(p.total_effective_free_bytes);
  document.getElementById("hero-total").textContent = fmtBytes(p.total_capacity_bytes);
  document.getElementById("hero-healthy").textContent = p.healthy_accounts || 0;
  document.getElementById("hero-strategy").textContent = p.strategy || "most_free_space";
  document.getElementById("hero-meter").style.width = Math.min(100, ((p.pool_fill_ratio || 0) * 100)).toFixed(1) + "%";
  document.getElementById("kpi-used").textContent = fmtBytes(p.total_used_bytes);
  document.getElementById("kpi-reserved").textContent = fmtBytes(p.total_reserved_bytes);
  document.getElementById("kpi-files").textContent = p.stored_files_count || 0;
  document.getElementById("kpi-folders").textContent = p.virtual_folders_count || 0;
  document.getElementById("nav-acc-count").textContent = STATE.accounts.length;

  const sel = document.getElementById("up-pref-acc");
  sel.innerHTML = '<option value="">Auto-Select Best Account</option>' +
    STATE.accounts.map(a => `<option value="${esc(a.id)}">${esc(a.email)} (${fmtBytes(a.effective_free_bytes)} free)</option>`).join("");

  const mini = document.getElementById("mini-accounts-list");
  mini.innerHTML = STATE.accounts.length === 0
    ? '<div class="muted-note">No Google Drive accounts connected yet. Click + Connect Google Drive.</div>'
    : STATE.accounts.map(a => {
        const dot = a.health_status === "healthy" ? "dot-ok" : (a.health_status === "disabled" ? "dot-err" : "dot-warn");
        return `<div class="ledger-row"><span><span class="dot ${dot}"></span> <strong>${esc(a.email)}</strong></span><span class="num">${fmtBytes(a.effective_free_bytes)} free</span></div>`;
      }).join("");

  document.getElementById("accounts-tbody").innerHTML = STATE.accounts.map(a => {
    const pct = ((a.fill_ratio || 0) * 100).toFixed(1);
    const armDel = STATE.confirmDel["acc:" + a.id];
    const armDrain = STATE.confirmDel["drain:" + a.id];
    return `<tr>
      <td><strong>${esc(a.email)}</strong><div class="muted-note"><code>${esc(a.id)}</code> &middot; w=${a.weight}</div></td>
      <td><code>${esc(a.health_status)}</code> &middot; ${esc(a.auth_mode)}</td>
      <td class="num">${fmtBytes(a.quota_used_bytes)} / ${fmtBytes(a.quota_limit_bytes)} (${pct}%)</td>
      <td class="num"><strong>${fmtBytes(a.effective_free_bytes)}</strong></td>
      <td class="num">${a.upload_count}</td>
      <td class="row-gap">
        <button type="button" class="btn btn-ghost btn-sm" data-acc="${esc(a.id)}" onclick="syncOne(this.dataset.acc)">Sync</button>
        <button type="button" class="btn ${armDrain ? "btn-danger" : "btn-warn"} btn-sm" data-acc="${esc(a.id)}" onclick="drainAcc(this.dataset.acc)">${armDrain ? "Confirm Drain" : "Drain"}</button>
        <button type="button" class="btn btn-ghost btn-sm" data-acc="${esc(a.id)}" onclick="toggleAcc(this.dataset.acc, ${!a.enabled})">${a.enabled ? "Disable" : "Enable"}</button>
        <button type="button" class="btn ${armDel ? "btn-danger" : "btn-ghost"} btn-sm" data-acc="${esc(a.id)}" onclick="deleteAcc(this.dataset.acc)">${armDel ? "Confirm Remove" : "Remove"}</button>
      </td>
    </tr>`;
  }).join("") || '<tr><td colspan="6" class="muted-note">No Drive accounts connected.</td></tr>';

  const strip = document.getElementById("folders-strip");
  strip.innerHTML = `<button type="button" class="vf-pill ${STATE.activeFolder === "" ? "active" : ""}" data-folder="" onclick="pickFolder(this.dataset.folder)">All Folders</button>` +
    STATE.folders.map(f => `<button type="button" class="vf-pill ${STATE.activeFolder === f.path ? "active" : ""}" data-folder="${esc(f.path)}" onclick="pickFolder(this.dataset.folder)">${esc(f.path)} (${f.file_count}) &middot; ${esc(f.placement_policy)}</button>`).join("");

  if (cfg) {
    document.getElementById("cfg-strategy").value = cfg.strategy || "most_free_space";
    document.getElementById("cfg-margin").value = Math.round((cfg.reserve_margin_bytes || 0) / 1048576);
    document.getElementById("cfg-ratio").value = cfg.max_fill_ratio || 0.95;
    document.getElementById("cfg-qsync").value = cfg.quota_sync_interval_secs != null ? cfg.quota_sync_interval_secs : 900;
    document.getElementById("cfg-autodrain").checked = cfg.auto_rebalance_on_quota_drop !== false;
    document.getElementById("cfg-root").value = cfg.root_folder_name || "CenterDriveStorage";
    document.getElementById("cfg-cid").value = cfg.oauth_client_id || "";
  }
}

function renderFiles() {
  document.getElementById("files-tbody").innerHTML = STATE.files.map(f => {
    const arm = STATE.confirmDel["file:" + f.id];
    const safeView = safeHttpUrl(f.web_view_link);
    const openLink = safeView ? `<a class="doc-link" href="${esc(safeView)}" target="_blank" rel="noopener noreferrer">Drive</a>` : "";
    return `<tr>
      <td><strong>${esc(f.virtual_full_path)}</strong><div class="muted-note">${esc(f.mime_type)}</div></td>
      <td>${esc(f.account_email)}<div class="muted-note"><code>${esc(f.drive_file_id)}</code></div></td>
      <td class="num">${fmtBytes(f.size_bytes)}</td>
      <td><code>${esc((f.sha256_hex || "").slice(0, 12))}</code></td>
      <td class="row-gap">
        <a class="btn btn-ghost btn-sm" style="text-decoration:none;display:inline-flex;align-items:center;" href="${BASE_NS}/files/${encodeURIComponent(f.id)}/download">Download</a>
        ${openLink}
        <button type="button" class="btn ${arm ? "btn-danger" : "btn-ghost"} btn-sm" data-fid="${esc(f.id)}" onclick="deleteFileUi(this.dataset.fid)">${arm ? "Confirm Delete" : "Delete"}</button>
      </td>
    </tr>`;
  }).join("") || '<tr><td colspan="5" class="muted-note">No stored files match the current filter.</td></tr>';
}

function pickFolder(p) { STATE.activeFolder = p; renderOverview(); loadFiles(); }
function onFilterInput(v) { STATE.filterText = v.trim(); clearTimeout(window._flt); window._flt = setTimeout(loadFiles, 220); }

function startOAuthStatusPoll(expectedState) {
  stopOAuthPoll();
  if (!expectedState) return;
  const startedAt = Date.now();
  window._oauthPoll = setInterval(async () => {
    if (STATE.oauthState !== expectedState || Date.now() - startedAt > 180000) {
      stopOAuthPoll();
      return;
    }
    try {
      const st = await apiCall("/oauth/status?state=" + encodeURIComponent(expectedState));
      if (STATE.oauthState !== expectedState) { stopOAuthPoll(); return; }
      if (st.status === "completed") {
        stopOAuthPoll();
        closeLoginModal();
        showToast("Connected Google Drive " + (st.email || st.account_id || ""));
        await refreshState();
      } else if (st.status === "not_found") {
        stopOAuthPoll();
      }
    } catch (_) {}
  }, 2000);
}

async function startGoogleOAuth() {
  try {
    stopOAuthPoll();
    const redirectUri = window.location.origin + BASE_NS + "/oauth/callback";
    const res = await apiCall("/oauth/start", {
      method: "POST",
      json: {
        account_id: document.getElementById("oa-acc-id").value || null,
        flow_mode: document.getElementById("oa-mode").value,
        redirect_uri: redirectUri
      }
    });
    STATE.oauthState = res.oauth.state;
    STATE.oauthUrl = res.oauth.auth_url;
    const linkEl = document.getElementById("oa-direct-link");
    if (linkEl) linkEl.href = safeHttpUrl(res.oauth.auth_url) || "#oauth";
    const hintEl = document.getElementById("oa-flow-hint");
    document.getElementById("oa-exchange-box").classList.remove("hidden");
    const popup = window.open(res.oauth.auth_url, "cds_google_oauth", "width=540,height=680");
    if (res.oauth.flow_mode === "popup") {
      if (hintEl) hintEl.textContent = "Waiting for Google Sign-In callback (or paste callback URL below)...";
      startOAuthStatusPoll(STATE.oauthState);
      showToast(popup ? "Sign in with Google - will auto-connect" : "Popup blocked - click Open Sign-In Link");
    } else {
      if (hintEl) hintEl.textContent = "Sign in on Google, copy the authorization code, and paste it below.";
      showToast(popup ? "Sign in, then paste the Google authorization code" : "Click Open Sign-In Link, then paste the code");
    }
  } catch (e) { showToast(e.message, true); }
}

async function copyOAuthLink() {
  if (!STATE.oauthUrl) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(STATE.oauthUrl);
      showToast("Copied Google Sign-In link");
      return;
    }
  } catch (_) {}
  showToast("Right-click Open Sign-In Link to copy");
}

async function exchangeGoogleCode() {
  try {
    const code = document.getElementById("oa-code").value.trim();
    const res = await apiCall("/oauth/exchange", { method: "POST", json: { state: STATE.oauthState, code } });
    document.getElementById("oa-code").value = "";
    closeLoginModal();
    showToast("Connected " + res.account.email);
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function submitTokenAccount() {
  try {
    const rawRef = document.getElementById("tk-refresh").value.trim();
    const isJson = rawRef.startsWith("{");
    const res = await apiCall("/accounts", {
      method: "POST",
      json: {
        email: document.getElementById("tk-email").value.trim() || null,
        weight: Number(document.getElementById("tk-weight").value || 1),
        access_token: document.getElementById("tk-access").value.trim() || null,
        refresh_token: isJson ? null : (rawRef || null),
        credentials_json: isJson ? rawRef : null,
        verify_quota: document.getElementById("tk-verify").checked
      }
    });
    showToast("Saved Drive account " + res.account.email);
    closeLoginModal();
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function importProfiles() {
  try {
    const res = await apiCall("/accounts/import-profiles", { method: "POST", json: { verify_quota: true } });
    const skippedNote = res.skipped_count ? (" (" + res.skipped_count + " non-Drive skipped)") : "";
    showToast("Imported " + res.count + " Drive profile(s)" + skippedNote);
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function syncAllQuotas() {
  try {
    const res = await apiCall("/accounts/sync", { method: "POST", json: {} });
    showToast("Synced live Drive quota for " + res.count + " account(s)");
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function syncOne(id) {
  try { await apiCall("/accounts/sync", { method: "POST", json: { account_id: id } }); showToast("Synced " + id); await refreshState(); }
  catch (e) { showToast(e.message, true); }
}

async function drainAcc(id) {
  const k = "drain:" + id;
  if (!STATE.confirmDel[k]) { STATE.confirmDel[k] = true; renderOverview(); return; }
  delete STATE.confirmDel[k];
  try {
    const res = await apiCall("/accounts/drain", {
      method: "POST",
      json: { account_id: id, dry_run: false, disable_source: true, force_unpin: true }
    });
    const r = res.report;
    if (r.remaining_files === 0) {
      showToast(`Drained ${id} to 0 B (${r.executed_moves} file(s), ${fmtBytes(r.moved_bytes)} moved)`);
    } else {
      showToast(`Moved ${r.executed_moves} file(s); ${r.remaining_files} remaining (${fmtBytes(r.remaining_bytes)}) - add more healthy Drive space`, true);
    }
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function dismissAlert(accountId) {
  try {
    await apiCall("/accounts/alerts/clear", { method: "POST", json: { account_id: accountId || null } });
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function toggleAcc(id, enabled) {
  try { await apiCall("/accounts/toggle", { method: "POST", json: { account_id: id, enabled } }); await refreshState(); }
  catch (e) { showToast(e.message, true); }
}

async function deleteAcc(id) {
  const k = "acc:" + id;
  if (!STATE.confirmDel[k]) { STATE.confirmDel[k] = true; renderOverview(); return; }
  delete STATE.confirmDel[k];
  try { await apiCall("/accounts/" + encodeURIComponent(id), { method: "DELETE" }); showToast("Removed " + id); await refreshState(); }
  catch (e) { showToast(e.message, true); }
}

async function simulatePlan() {
  try {
    const f = document.getElementById("up-file").files[0];
    const sz = f ? f.size : 1048576;
    const res = await apiCall("/storage/plan", { method: "POST", json: { folder_path: document.getElementById("up-folder").value, size_bytes: sz } });
    const box = document.getElementById("upload-outcome");
    box.classList.remove("hidden");
    box.textContent = "Dry-Run Route: " + res.plan.reason;
  } catch (e) { showToast(e.message, true); }
}

async function uploadBalanced() {
  try {
    const fileIn = document.getElementById("up-file");
    const urlVal = document.getElementById("up-url").value.trim();
    const folder = document.getElementById("up-folder").value.trim() || "/";
    const policy = document.getElementById("up-policy").value;
    const pref = document.getElementById("up-pref-acc").value;
    let res;
    if (fileIn.files.length > 0) {
      const fd = new FormData();
      fd.append("folder_path", folder);
      fd.append("placement_policy", policy);
      if (pref) fd.append("preferred_account_id", pref);
      fd.append("file", fileIn.files[0]);
      res = await apiCall("/files/upload", { method: "POST", body: fd });
    } else if (urlVal) {
      const fname = urlVal.split("/").pop().split("?")[0] || "remote.bin";
      res = await apiCall("/files/upload", { method: "POST", json: { file_name: fname, folder_path: folder, placement_policy: policy, preferred_account_id: pref || null, source_url: urlVal } });
    } else {
      throw new Error("Select a local file or enter an HTTPS source URL");
    }
    const box = document.getElementById("upload-outcome");
    box.classList.remove("hidden");
    box.textContent = `Saved ${res.result.file.virtual_full_path} -> ${res.result.file.account_email} (${fmtBytes(res.result.account_effective_free_after_bytes)} free remaining)`;
    showToast("Saved to " + res.result.file.account_email);
    fileIn.value = "";
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function createFolderUi() {
  try {
    const path = document.getElementById("new-vf-path").value.trim() || "/";
    const policy = document.getElementById("new-vf-policy").value;
    await apiCall("/folders", { method: "POST", json: { path, placement_policy: policy } });
    showToast("Created virtual folder " + path);
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function deleteFileUi(id) {
  const k = "file:" + id;
  if (!STATE.confirmDel[k]) { STATE.confirmDel[k] = true; renderFiles(); return; }
  delete STATE.confirmDel[k];
  try { await apiCall("/files/" + encodeURIComponent(id), { method: "DELETE" }); showToast("Deleted file"); await refreshState(); }
  catch (e) { showToast(e.message, true); }
}

async function saveConfigUi() {
  try {
    await apiCall("/config", {
      method: "POST",
      json: {
        strategy: document.getElementById("cfg-strategy").value,
        reserve_margin_bytes: Number(document.getElementById("cfg-margin").value || 0) * 1048576,
        max_fill_ratio: Number(document.getElementById("cfg-ratio").value || 0.95),
        quota_sync_interval_secs: Number(document.getElementById("cfg-qsync").value || 0),
        auto_rebalance_on_quota_drop: document.getElementById("cfg-autodrain").checked,
        root_folder_name: document.getElementById("cfg-root").value.trim(),
        oauth_client_id: document.getElementById("cfg-cid").value.trim() || null,
        oauth_client_secret: document.getElementById("cfg-csec").value.trim() || "***"
      }
    });
    showToast("Updated pool configuration");
    await refreshState();
  } catch (e) { showToast(e.message, true); }
}

async function runRebalance(dryRun) {
  try {
    const res = await apiCall("/storage/rebalance", { method: "POST", json: { dry_run: dryRun } });
    const pre = document.getElementById("rebalance-out");
    pre.classList.remove("hidden");
    pre.textContent = JSON.stringify(res.report, null, 2);
    showToast(dryRun ? `Dry-run proposed ${res.report.proposed_moves} move(s)` : `Executed ${res.report.executed_moves} move(s)`);
    if (!dryRun) await refreshState();
  } catch (e) { showToast(e.message, true); }
}

window.addEventListener("keydown", ev => {
  if (ev.key === "Escape") closeLoginModal();
});
window.addEventListener("message", ev => {
  if (ev.origin === window.location.origin && ev.data && ev.data.type === "center_drive_oauth_done") {
    closeLoginModal();
    showToast("Connected Google Drive account " + ev.data.account_id);
    refreshState();
  }
});
document.addEventListener("DOMContentLoaded", refreshState);
"##;
