//! Dual-theme zero-CDN Bento Console UI for `center-drive-storage` (`GET /ui`).

pub mod scripts;
pub mod styles;

use crate::domain::MODULE_NAMESPACE;
use crate::rpc::html_escape;
use crate::service::CenterDriveService;

pub fn render_console_html(service: &CenterDriveService) -> String {
    let ver = env!("CARGO_PKG_VERSION");
    let (oauth_ready, oauth_source) = service.oauth_readiness();
    let stats = service.get_pool_stats().ok();
    let strategy = stats
        .as_ref()
        .map_or("most_free_space", |s| s.strategy.as_str());
    let acc_count = stats.as_ref().map_or(0, |s| s.total_accounts);
    let healthy_count = stats.as_ref().map_or(0, |s| s.healthy_accounts);
    let safe_source = html_escape(oauth_source);
    let oauth_dot = if oauth_ready { "dot-ok" } else { "dot-warn" };
    let css = styles::CONSOLE_CSS;
    let js = scripts::CONSOLE_JS;

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Center Drive Storage v{ver}</title>
<style>{css}</style>
</head>
<body>
<div class="shell">
  <aside class="rail">
    <div class="brand">
      <svg class="ic-lg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M4 7a3 3 0 0 1 3-3h10a3 3 0 0 1 3 3v10a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3V7Z"/><path d="M4 12h16"/><circle cx="8" cy="8.5" r="1"/><circle cx="8" cy="15.5" r="1"/></svg>
      <div>
        <div class="brand-title">Center Drive</div>
        <div class="brand-sub">Storage Pool v{ver}</div>
      </div>
    </div>
    <nav class="nav" role="tablist">
      <button type="button" class="nav-btn active" data-view="overview" onclick="switchView('overview')">
        <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>
        <span>Overview &amp; Upload</span>
      </button>
      <button type="button" class="nav-btn" data-view="accounts" onclick="switchView('accounts')">
        <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M19 8v6m-3-3h6"/></svg>
        <span>Drive Accounts</span>
        <span class="pill-num" id="nav-acc-count">{acc_count}</span>
      </button>
      <button type="button" class="nav-btn" data-view="files" onclick="switchView('files')">
        <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>
        <span>Folders &amp; Files</span>
      </button>
      <button type="button" class="nav-btn" data-view="rebalance" onclick="switchView('rebalance')">
        <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M16 3h5v5"/><path d="M4 20 21 3"/><path d="M21 16v5h-5"/><path d="M15 15l6 6"/><path d="M4 4l5 5"/></svg>
        <span>Rebalance &amp; Config</span>
      </button>
    </nav>
    <div class="rail-foot">
      <div class="status-line"><span class="dot {oauth_dot}"></span><span>OAuth: <code>{safe_source}</code></span></div>
      <a class="doc-link" href="{MODULE_NAMESPACE}/docs">API Reference &amp; OpenAPI</a>
    </div>
  </aside>

  <main class="canvas">
    <header class="topbar">
      <div class="search-wrap">
        <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
        <input id="global-filter" type="search" aria-label="Filter distributed files or virtual paths" placeholder="Filter distributed files or virtual paths..." oninput="onFilterInput(this.value)">
      </div>
      <div class="top-actions">
        <input id="admin-token-in" type="password" aria-label="Admin API Token" class="token-mini" placeholder="Admin Token (optional)" oninput="saveAdminToken(this.value)">
        <button type="button" class="btn btn-ghost" onclick="syncAllQuotas()">Sync Quotas</button>
        <button type="button" class="btn btn-ghost" onclick="toggleTheme()" id="theme-btn">Light Mode</button>
        <button type="button" class="btn btn-primary" onclick="openLoginModal()">+ Connect Google Drive</button>
      </div>
    </header>

    <div id="quota-alerts-box" class="alert-strip hidden" role="region" aria-label="Quota downgrade alerts"></div>

    <section class="bento-grid" data-pane="overview">
      <div class="card hero-card">
        <div class="eyebrow">AGGREGATE MULTI-DRIVE FREE CAPACITY</div>
        <div class="hero-metric" id="hero-free">-- GB</div>
        <div class="hero-sub">of <span id="hero-total">-- GB</span> total across <span id="hero-healthy">{healthy_count}</span> healthy Drive account(s) &middot; Strategy <code id="hero-strategy">{strategy}</code></div>
        <div class="meter-track"><div class="meter-fill" id="hero-meter" style="width:0%"></div></div>
        <div class="hero-kpis">
          <div><span class="k-lbl">Used</span><strong id="kpi-used">0 B</strong></div>
          <div><span class="k-lbl">In-Flight Reserved</span><strong id="kpi-reserved">0 B</strong></div>
          <div><span class="k-lbl">Stored Files</span><strong id="kpi-files">0</strong></div>
          <div><span class="k-lbl">Virtual Folders</span><strong id="kpi-folders">0</strong></div>
        </div>
      </div>

      <div class="card quota-card">
        <div class="card-head">
          <h2>Connected Drive Pool</h2>
          <button type="button" class="btn btn-ghost btn-sm" onclick="refreshState()">Refresh</button>
        </div>
        <div id="mini-accounts-list" class="ledger-list"></div>
      </div>
    </section>

    <section class="card" data-pane="overview">
      <div class="card-head">
        <h2>Smart Load-Balanced File Upload</h2>
        <span class="muted-note">Auto-selects cleanest Google Drive, materializes folder path &amp; fails over on 403 quota</span>
      </div>
      <div class="form-grid">
        <div>
          <label class="fld-lbl" for="up-folder">Virtual Folder Path</label>
          <input id="up-folder" value="/renders/2026-12" placeholder="/renders/2026-12">
        </div>
        <div>
          <label class="fld-lbl" for="up-policy">Folder Placement Policy</label>
          <select id="up-policy">
            <option value="auto_balance">auto_balance (Most Free / Strategy)</option>
            <option value="folder_affinity">folder_affinity (Co-locate, Spillover when Full)</option>
            <option value="pinned_account">pinned_account (Strict Single Drive)</option>
          </select>
        </div>
        <div>
          <label class="fld-lbl" for="up-pref-acc">Preferred / Pinned Account (optional)</label>
          <select id="up-pref-acc"><option value="">Auto-Select Best Account</option></select>
        </div>
      </div>
      <div class="form-grid" style="margin-top:10px;">
        <div>
          <label class="fld-lbl" for="up-file">Local File (Multipart Upload)</label>
          <input id="up-file" type="file">
        </div>
        <div>
          <label class="fld-lbl" for="up-url">Or Remote HTTPS Source URL (SSRF-Guarded)</label>
          <input id="up-url" placeholder="https://example.com/artifact.zip">
        </div>
        <div class="btn-align">
          <button type="button" class="btn btn-ghost" onclick="simulatePlan()">Preview Route</button>
          <button type="button" class="btn btn-primary" onclick="uploadBalanced()">Save Balanced to Drive</button>
        </div>
      </div>
      <div id="upload-outcome" class="outcome-box hidden"></div>
    </section>

    <section class="card hidden" data-pane="accounts">
      <div class="card-head">
        <h2>Connected Google Drive Accounts</h2>
        <div class="row-gap">
          <button type="button" class="btn btn-ghost btn-sm" onclick="importProfiles()">Scan Rclone / CLI Profiles</button>
          <button type="button" class="btn btn-primary btn-sm" onclick="openLoginModal()">+ Add Drive Account</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Account / Email</th><th>Health &amp; Mode</th><th class="num">Used / Limit</th><th class="num">Effective Free</th><th class="num">Uploads</th><th>Actions</th></tr></thead>
          <tbody id="accounts-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card" data-pane="files">
      <div class="card-head">
        <h2>Virtual Folders &amp; Distributed Files Ledger</h2>
        <div class="row-gap">
          <input id="new-vf-path" aria-label="New virtual folder path" placeholder="/datasets/train" style="width:170px">
          <select id="new-vf-policy" aria-label="New folder placement policy" style="width:155px">
            <option value="auto_balance">auto_balance</option>
            <option value="folder_affinity">folder_affinity</option>
            <option value="pinned_account">pinned_account</option>
          </select>
          <button type="button" class="btn btn-ghost btn-sm" onclick="createFolderUi()">+ Create Folder</button>
        </div>
      </div>
      <div id="folders-strip" class="pills-strip"></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Virtual Path / File</th><th>Assigned Google Drive</th><th class="num">Size</th><th>SHA-256</th><th>Actions</th></tr></thead>
          <tbody id="files-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card hidden" data-pane="rebalance">
      <div class="card-head">
        <h2>Cross-Account Storage Rebalancer &amp; Pool Settings</h2>
      </div>
      <div class="form-grid">
        <div>
          <label class="fld-lbl" for="cfg-strategy">Global Load-Balancing Strategy</label>
          <select id="cfg-strategy">
            <option value="most_free_space">most_free_space</option>
            <option value="weighted_free_ratio">weighted_free_ratio</option>
            <option value="folder_affinity">folder_affinity</option>
            <option value="round_robin">round_robin</option>
          </select>
        </div>
        <div>
          <label class="fld-lbl" for="cfg-margin">Safety Reserve Margin (MiB)</label>
          <input id="cfg-margin" type="number" min="0" value="256">
        </div>
        <div>
          <label class="fld-lbl" for="cfg-ratio">Max Fill Ratio (0.10 - 0.99)</label>
          <input id="cfg-ratio" type="number" step="0.01" min="0.10" max="0.99" value="0.95">
        </div>
      </div>
      <div class="form-grid" style="margin-top:10px;">
        <div>
          <label class="fld-lbl" for="cfg-qsync">Periodic Quota Watch (sec, 0=off)</label>
          <input id="cfg-qsync" type="number" min="0" max="86400" value="900">
        </div>
        <div class="btn-align" style="padding-bottom:6px;">
          <label class="chk-lbl"><input id="cfg-autodrain" type="checkbox" checked> Auto-Evacuate on Quota Drop</label>
        </div>
        <div>
          <label class="fld-lbl" for="cfg-root">Physical Drive Root Folder</label>
          <input id="cfg-root" value="CenterDriveStorage">
        </div>
      </div>
      <div class="form-grid" style="margin-top:10px;">
        <div>
          <label class="fld-lbl" for="cfg-cid">Google OAuth Client ID (optional)</label>
          <input id="cfg-cid" placeholder="xxx.apps.googleusercontent.com">
        </div>
        <div>
          <label class="fld-lbl" for="cfg-csec">Google OAuth Client Secret (sealed)</label>
          <input id="cfg-csec" type="password" placeholder="Leave blank to keep existing">
        </div>
      </div>
      <div class="row-gap" style="margin-top:12px;">
        <button type="button" class="btn btn-primary" onclick="saveConfigUi()">Save Configuration</button>
        <button type="button" class="btn btn-ghost" onclick="runRebalance(true)">Preview Rebalance (Dry-Run)</button>
        <button type="button" class="btn btn-ghost" onclick="runRebalance(false)">Execute Live Rebalance</button>
      </div>
      <pre id="rebalance-out" class="code-out hidden"></pre>
    </section>
  </main>
</div>

<div id="login-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="login-modal-title">
  <div class="modal-card">
    <div class="card-head">
      <h2 id="login-modal-title">Connect Google Drive Account</h2>
      <button type="button" class="btn btn-ghost btn-sm" onclick="closeLoginModal()">Close</button>
    </div>
    <div class="seg-bar">
      <button type="button" class="seg-btn active" id="seg-oauth" onclick="switchLoginMode('oauth')">1-Click Google OAuth2</button>
      <button type="button" class="seg-btn" id="seg-token" onclick="switchLoginMode('token')">Token / Credentials JSON</button>
    </div>
    <div id="pane-oauth">
      <p class="muted-note">Sign in with non-sensitive <code>drive.file</code> scope (offline refresh token). Auto-detects localhost callback popup vs remote copy-paste code.</p>
      <div class="form-grid">
        <div>
          <label class="fld-lbl" for="oa-acc-id">Account Alias (optional)</label>
          <input id="oa-acc-id" placeholder="Auto-derived from Gmail">
        </div>
        <div>
          <label class="fld-lbl" for="oa-mode">OAuth Redirect Mode</label>
          <select id="oa-mode">
            <option value="auto" selected>Auto-Detect (Localhost / Remote)</option>
            <option value="remote">Remote Copy-Paste Code</option>
            <option value="popup">Browser Callback Popup</option>
          </select>
        </div>
        <div class="btn-align">
          <button type="button" class="btn btn-primary" onclick="startGoogleOAuth()">Open Google Login</button>
        </div>
      </div>
      <div id="oa-exchange-box" class="hidden" style="margin-top:12px;">
        <div class="row-gap" style="margin-bottom:8px;justify-content:space-between;">
          <span id="oa-flow-hint" class="muted-note">Complete Google Sign-In in the opened tab or paste code below.</span>
          <div class="row-gap">
            <a id="oa-direct-link" class="doc-link" href="#oauth" target="_blank" rel="noopener noreferrer">Open Sign-In Link</a>
            <button type="button" class="btn btn-ghost btn-sm" onclick="copyOAuthLink()">Copy Link</button>
          </div>
        </div>
        <label class="fld-lbl" for="oa-code">Paste Authorization Code or Full Callback URL</label>
        <div class="row-gap">
          <input id="oa-code" style="flex:1" placeholder="4/0AVG... or http://.../oauth/callback?code=...">
          <button type="button" class="btn btn-primary" onclick="exchangeGoogleCode()">Complete Login</button>
        </div>
      </div>
    </div>
    <div id="pane-token" class="hidden">
      <div class="form-grid">
        <div>
          <label class="fld-lbl" for="tk-email">Google Account Email</label>
          <input id="tk-email" placeholder="drive-node-01@gmail.com">
        </div>
        <div>
          <label class="fld-lbl" for="tk-weight">Load Weight (1 - 100)</label>
          <input id="tk-weight" type="number" min="1" max="100" value="1">
        </div>
        <div class="btn-align">
          <label class="chk-lbl"><input id="tk-verify" type="checkbox" checked> Verify Live Quota</label>
        </div>
      </div>
      <label class="fld-lbl" style="margin-top:10px;" for="tk-access">Access Token (ya29...) or Refresh Token / Credentials JSON</label>
      <div class="vault-row">
        <input id="tk-access" class="secret-blur" placeholder="ya29... (optional if refresh_token or JSON provided)">
        <button type="button" class="btn btn-ghost btn-sm" onclick="toggleBlur('tk-access')">Reveal</button>
      </div>
      <div class="vault-row" style="margin-top:8px;">
        <input id="tk-refresh" aria-label="Refresh token or credentials JSON" class="secret-blur" placeholder="1//0e... Refresh Token or full credentials.json">
        <button type="button" class="btn btn-ghost btn-sm" onclick="toggleBlur('tk-refresh')">Reveal</button>
      </div>
      <div class="row-gap" style="margin-top:14px;justify-content:flex-end;">
        <button type="button" class="btn btn-primary" onclick="submitTokenAccount()">Save to Storage Pool</button>
      </div>
    </div>
  </div>
</div>

<div id="toast" class="toast hidden" role="status" aria-live="polite"></div>
<script>const BASE_NS = "{MODULE_NAMESPACE}";
{js}</script>
</body>
</html>"##
    )
}
