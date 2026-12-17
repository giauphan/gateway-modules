//! Embedded Zero-CDN Dashboard UI Renderer.

mod scripts;
mod scripts_accounts;
mod scripts_gh_runner;
mod scripts_render;
mod styles;

use crate::domain::PHYSICAL_TABLE_TASK;
use crate::rpc::html_escape;
use crate::service::ColabCronService;
use scripts::DASHBOARD_ACTIONS_JS;
use scripts_accounts::DASHBOARD_ACCOUNTS_JS;
use scripts_gh_runner::DASHBOARD_GH_RUNNER_JS;
use scripts_render::DASHBOARD_RENDER_JS;
use styles::DASHBOARD_CSS;

#[must_use]
pub fn render_dashboard_html(service: &ColabCronService) -> String {
    render_dashboard_html_opts(service, "all", true)
}

#[must_use]
pub fn render_dashboard_html_opts(
    service: &ColabCronService,
    initial_tab: &str,
    include_cfg: bool,
) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let cfg_opt = include_cfg.then(|| service.get_config().ok()).flatten();
    let orch_raw = cfg_opt
        .as_ref()
        .map(|c| c.public_orchestrator_url.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("https://your-tunnel.trycloudflare.com/custom/colab-cron");
    let orch_placeholder = html_escape(orch_raw);
    let safe_tab = match initial_tab {
        "tasks" | "workers" | "accounts" | "logs" | "all" => initial_tab,
        _ => "all",
    };

    let head = render_head_and_header(version);
    let tasks_section = render_tasks_section();
    let body_sections = render_body_sections(&orch_placeholder);
    let account_sections = ACCOUNTS_AND_GITHUB_HTML;
    format!(
        "{head}\n{tasks_section}\n{body_sections}\n{account_sections}\n</div>\n<div class=\"toast\" id=\"toast\"></div>\n<script>const INITIAL_TAB = \"{safe_tab}\";\n{DASHBOARD_ACTIONS_JS}\n{DASHBOARD_ACCOUNTS_JS}\n{DASHBOARD_GH_RUNNER_JS}\n{DASHBOARD_RENDER_JS}</script>\n</body>\n</html>\n"
    )
}

fn render_head_and_header(version: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Colab CI/CD &amp; Cron Orchestrator v{version}</title>
  <style>{DASHBOARD_CSS}</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div class="title">
      <span>⚡ Colab CI/CD &amp; Cron Orchestrator</span>
      <span class="badge b-info">v{version}</span>
      <span class="badge b-ok">Native Rust</span>
    </div>
    <div class="row">
      <input id="admin-api-token" type="password" placeholder="Admin API Token (X-Admin-Token)" oninput="setSessionAdminToken(this.value)">
      <button onclick="runTickNow()">⚡ Run Scheduler Tick Now</button>
      <button class="sec" onclick="refreshAll()">↻ Refresh</button>
    </div>
  </div>
  <div id="auth-banner" class="card" style="display:none;border-color:var(--warn);color:#fde68a;padding:10px 14px;">
    🔒 Direct HTTP authentication required: enter your <b>Admin API Token</b> above and click <b>↻ Refresh</b>.
  </div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Colab Tasks</div><div class="kpi-val" id="kpi-tasks">-</div></div>
    <div class="kpi"><div class="kpi-label">Colab Workers Online</div><div class="kpi-val" id="kpi-workers">-</div></div>
    <div class="kpi"><div class="kpi-label">Active Worker Slots</div><div class="kpi-val" id="kpi-slots">-</div></div>
    <div class="kpi"><div class="kpi-label">Cronjobs Enabled</div><div class="kpi-val" id="kpi-cron">-</div></div>
    <div class="kpi"><div class="kpi-label">Pipeline Runs</div><div class="kpi-val" id="kpi-runs">-</div></div>
    <div class="kpi"><div class="kpi-label">Auto Failovers</div><div class="kpi-val" id="kpi-failovers">-</div></div>
  </div>
  <div class="tabs" role="tablist">
    <button class="tab-btn" id="tab-btn-tasks" onclick="switchColabTab('tasks')">📋 Tasks (<span id="tab-tasks-count">0</span>)</button>
    <button class="tab-btn" id="tab-btn-workers" onclick="switchColabTab('workers')">⚡ Workers &amp; Pipelines</button>
    <button class="tab-btn" id="tab-btn-accounts" onclick="switchColabTab('accounts')">🔐 Accounts &amp; GitHub</button>
    <button class="tab-btn" id="tab-btn-logs" onclick="switchColabTab('logs')">📜 Logs &amp; Secrets</button>
    <button class="tab-btn" id="tab-btn-all" onclick="switchColabTab('all')">🌐 All Sections</button>
  </div>"#
    )
}

fn render_tasks_section() -> String {
    format!(
        r#"  <div class="tab-section" data-tab="tasks">
    <div class="card">
      <h2>
        <span>0. Colab Tasks Queue &amp; Execution (SQLite: <code>{PHYSICAL_TABLE_TASK}</code>)</span>
        <span class="row" style="margin:0">
          <select id="task-status-filter" onchange="refreshAll()">
            <option value="">All Statuses</option>
            <option value="pending">pending</option>
            <option value="running">running</option>
            <option value="completed">completed</option>
            <option value="failed">failed</option>
            <option value="cancelled">cancelled</option>
          </select>
          <button class="sec" onclick="refreshAll()">↻ Refresh Tasks</button>
        </span>
      </h2>
      <div class="row">
        <input id="task-title" style="flex:2;min-width:200px" placeholder="Task Title (optional, auto-derived from command)">
        <select id="task-pipeline" style="flex:1;min-width:190px">
          <option value="">(Ad-hoc Shell / Python Command)</option>
        </select>
        <select id="task-gpu">
          <option value="">Any GPU / CPU</option>
          <option value="CPU">CPU</option>
          <option value="T4">T4 GPU</option>
          <option value="L4">L4 GPU</option>
          <option value="V100">V100 GPU</option>
          <option value="A100">A100 GPU</option>
          <option value="TPU_V2">TPU v2</option>
        </select>
      </div>
      <textarea id="task-cmd" placeholder="Shell / Python command to execute on Colab worker (e.g. nvidia-smi &amp;&amp; python3 -c &quot;import torch; print(torch.cuda.is_available())&quot;)"></textarea>
      <div class="row" style="margin-top:8px">
        <button class="ok" onclick="createColabTask(true)">⚡ Create &amp; Run on Colab</button>
        <button onclick="createColabTask(false)">+ Queue Pending Task</button>
      </div>
      <div id="task-inspector" class="card" style="display:none;background:var(--panel-alt);margin-top:12px">
        <h2>Task Inspector &amp; Editor <button class="sec" onclick="closeTaskInspector()">✕ Close</button></h2>
        <div class="row">
          <input id="task-edit-id" readonly style="min-width:230px;opacity:0.8">
          <input id="task-edit-title" style="flex:1" placeholder="Task title">
          <select id="task-edit-status">
            <option value="pending">pending</option>
            <option value="running">running</option>
            <option value="completed">completed</option>
            <option value="failed">failed</option>
            <option value="cancelled">cancelled</option>
          </select>
          <button onclick="saveColabTaskEdits()">💾 Save</button>
          <button class="ok" onclick="runColabTask(document.getElementById('task-edit-id').value)">▶ Run</button>
        </div>
        <textarea id="task-edit-cmd" style="min-height:70px"></textarea>
        <pre id="task-inspector-out">(No execution output yet)</pre>
      </div>
      <table>
        <thead><tr><th>Task ID / Title</th><th>Command / Pipeline</th><th>GPU</th><th>Status</th><th>Run / Worker</th><th>Output</th><th>Actions</th></tr></thead>
        <tbody id="tasks-tbody"><tr><td colspan="7">Loading tasks...</td></tr></tbody>
      </table>
    </div>
  </div>"#
    )
}

fn render_body_sections(orch_placeholder: &str) -> String {
    format!(
        r#"  <div class="tab-section" data-tab="workers">
    <div class="card">
      <h2>1. Connect Multi-Google Colab Workers (.ipynb Generator &amp; 1-Line Bootstrap)</h2>
      <div class="row">
        <input id="nb-worker-id" value="colab-t4-1" placeholder="Worker ID (e.g. colab-t4-1)" oninput="previewBootstrap()">
        <input id="nb-account-label" value="google-acct-1" placeholder="Account / COLAB_PROFILE" oninput="previewBootstrap()">
        <input id="nb-orch-url" value="{orch_placeholder}" style="min-width:300px" placeholder="Public Orchestrator URL" oninput="previewBootstrap()">
        <input id="nb-labels" value="colab,gpu,t4,rust,python" placeholder="Labels (comma-sep)" oninput="previewBootstrap()">
        <button onclick="downloadNotebook()">⬇ Download .ipynb</button>
      </div>
      <pre id="colab-oneliner"></pre>
      <div class="row">
        <input id="wk-id" placeholder="Worker ID (e.g. colab-t4-2)">
        <input id="wk-name" placeholder="Name">
        <input id="wk-acct" value="google-acct-2" placeholder="Account label">
        <select id="wk-gpu"><option>T4</option><option>L4</option><option>A100</option><option>V100</option><option>CPU</option></select>
        <select id="wk-mode"><option value="pull_agent">pull_agent</option><option value="push_tunnel">push_tunnel</option></select>
        <input id="wk-url" placeholder="Tunnel URL (push_tunnel only)">
        <input id="wk-labels" value="colab,gpu" placeholder="Labels">
        <button onclick="registerWorkerUi()">+ Register Worker</button>
      </div>
      <table>
        <thead><tr><th>Worker / Account</th><th>GPU &amp; Labels</th><th>Transport</th><th>Status</th><th>Slots</th><th>Action</th></tr></thead>
        <tbody id="workers-tbody"></tbody>
      </table>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2>2. Cronjob Scheduler <button class="sec" onclick="evaluateCron()">Preview Next 5 UTC</button></h2>
        <div class="row">
          <input id="cron-id" placeholder="Cron ID (e.g. nightly-ci)">
          <input id="cron-name" placeholder="Name">
          <input id="cron-pipeline" placeholder="Pipeline ID">
        </div>
        <div class="row">
          <input id="cron-expr" value="*/15 * * * *" placeholder="Cron (e.g. */15 * * * *, @daily, @every 5m)">
          <select id="cron-overlap">
            <option value="skip_if_running">skip_if_running</option>
            <option value="allow">allow</option>
            <option value="cancel_previous">cancel_previous</option>
            <option value="queue">queue</option>
          </select>
          <button onclick="saveCronJob()">Save Cronjob</button>
        </div>
        <div id="cron-preview" style="font-size:12px;color:var(--muted);margin-bottom:8px;"></div>
        <table>
          <thead><tr><th>Cron / Pipeline</th><th>Schedule</th><th>Next UTC Fire</th><th>Stats</th><th>Toggle</th></tr></thead>
          <tbody id="cron-tbody"></tbody>
        </table>
      </div>

      <div class="card">
        <h2>3. CI/CD Pipelines (DAG + Matrix)
          <span>
            <button type="button" class="sec tmpl-btn" id="pipe-preset-rust_ci" data-pipe-preset="rust_ci" aria-pressed="false" onclick="loadPreset('rust_ci')">Rust CI</button>
            <button type="button" class="sec tmpl-btn" id="pipe-preset-gpu_ml" data-pipe-preset="gpu_ml" aria-pressed="false" onclick="loadPreset('gpu_ml')">PyTorch GPU</button>
          </span>
        </h2>
        <textarea id="pipeline-json" style="min-height:150px" oninput="onPipelineJsonManualInput()"></textarea>
        <div class="row" style="margin-top:8px;">
          <button onclick="savePipeline()">Save Pipeline</button>
        </div>
        <table>
          <thead><tr><th>Pipeline</th><th>Branch</th><th>Jobs</th><th>Actions</th></tr></thead>
          <tbody id="pipelines-tbody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="tab-section" data-tab="logs">
    <div class="grid-2">
      <div class="card">
        <h2>4. Pipeline Runs &amp; Failover Queue</h2>
        <table>
          <thead><tr><th>Run / Branch</th><th>Status</th><th>DAG Jobs</th><th>Actions</th></tr></thead>
          <tbody id="runs-tbody"></tbody>
        </table>
      </div>

      <div class="card">
        <h2>5. Secret-Redacted Logs &amp; Write-Only Secrets</h2>
        <div class="row">
          <input id="sec-name" placeholder="SECRET_NAME (e.g. GITHUB_TOKEN)">
          <input id="sec-val" type="password" placeholder="Secret value (write-only)">
          <button onclick="saveSecret()">Save Secret</button>
        </div>
        <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">Stored Secrets: <span id="secrets-list"></span></div>
        <pre id="run-logs-box">(Select a run and click "Logs" to inspect secret-redacted output)</pre>
      </div>
    </div>
  </div>"#
    )
}

const ACCOUNTS_AND_GITHUB_HTML: &str = r##"  <div class="tab-section" data-tab="accounts">
    <div class="grid-2">
      <div class="card">
        <h2>
          <span>6. Multi-Account Google Colab Logins</span>
          <span class="badge b-muted" id="oauth-status-badge">OAuth: Checking...</span>
        </h2>
        <div class="login-modes" role="tablist">
          <button type="button" class="login-mode-btn active" id="login-mode-btn-oauth" onclick="switchAccountLoginMode('oauth', true)">🔐 Login with Google (Link)</button>
          <button type="button" class="login-mode-btn" id="login-mode-btn-token" onclick="switchAccountLoginMode('token', true)">⚡ Quick Token / JSON</button>
          <button type="button" class="login-mode-btn" id="login-mode-btn-cli" onclick="switchAccountLoginMode('cli', true)">📥 Import colab-cli</button>
        </div>

        <div class="login-pane" id="login-pane-oauth">
          <div class="row">
            <button type="button" class="ok" onclick="startGoogleOAuthLogin()">🔐 Login with Google (1-Click)</button>
            <input id="oauth-acc-id" style="flex:1;min-width:150px" placeholder="Account ID (optional — auto from email)">
            <select id="oauth-gpu"><option>T4</option><option>CPU</option><option>L4</option><option>A100</option><option>V100</option><option>TPU_V2</option></select>
          </div>
          <div id="oauth-link-box" style="display:none;border:1px solid var(--accent);border-radius:8px;padding:10px 12px;margin-bottom:10px;background:#0d1626;">
            <div class="row" style="margin-bottom:6px;">
              <b id="oauth-step1-label" style="font-size:12px;color:#93c5fd;">⏳ Waiting for Google Sign-In...</b>
              <a id="oauth-auth-link" href="#" target="_blank" rel="noopener" style="color:#60a5fa;font-weight:600;font-size:13px;">🌐 Open Google Login ↗</a>
              <button type="button" class="sec" onclick="copyCurrentOAuthLink()">📋 Copy Link</button>
            </div>
            <div id="oauth-url-row" style="font-size:11px;color:var(--muted);word-break:break-all;margin-bottom:8px;"><code id="oauth-auth-url-preview"></code></div>
            <div id="oauth-code-step" class="row" style="margin-bottom:0;display:none;">
              <b style="font-size:12px;color:#34d399;">Step 2:</b>
              <input id="oauth-code-input" style="flex:1;min-width:200px" placeholder="Paste authorization code from Google (or full redirect URL)">
              <button type="button" class="sec" onclick="pasteOAuthCode()">📋 Paste</button>
              <button type="button" class="ok" onclick="completeOAuthCodeLogin()">✅ Complete Login</button>
            </div>
          </div>
          <details id="oauth-setup-details" class="adv-details">
            <summary>⚙ Custom Google OAuth Client (optional — auto-uses colab-cli if installed)</summary>
            <div class="helper-box">
              <span>Custom OAuth Redirect URI: <code id="oauth-redirect-uri-preview"></code></span>
              <button type="button" class="sec" onclick="copyOAuthRedirectUri()">Copy URI</button>
            </div>
            <div class="row">
              <input id="oauth-cid" style="flex:2;min-width:220px" placeholder="Google OAuth Client ID (optional)" oninput="this.dataset.dirty='1'">
              <input id="oauth-csec" type="password" style="flex:1;min-width:160px" placeholder="OAuth Client Secret (optional)">
              <button type="button" class="sec" onclick="saveOAuthConfig()">Save OAuth Config</button>
            </div>
          </details>
        </div>

        <div class="login-pane hidden" id="login-pane-token">
          <div class="helper-box">
            <span>Paste <code>ya29...</code>, <code>Bearer ...</code>, or <code>credentials.json</code> · Get token via <code>gcloud auth print-access-token</code></span>
            <button type="button" class="sec" onclick="copyGcloudTokenCmd()">Copy Cmd</button>
          </div>
          <div class="row">
            <input id="acc-token" type="password" style="flex:2;min-width:220px" placeholder="Paste OAuth Access Token (ya29..., Bearer ..., or credentials.json)">
            <button type="button" class="sec" onclick="pasteColabToken()">📋 Paste</button>
            <button type="button" class="sec" onclick="toggleTokenVisibility()" title="Show/Hide Token">👁</button>
          </div>
          <div class="row">
            <input id="acc-id" style="flex:1;min-width:160px" placeholder="Account ID (optional — auto)">
            <select id="acc-gpu"><option>CPU</option><option>T4</option><option>L4</option><option>A100</option><option>V100</option>            <option>TPU_V2</option></select>
            <button type="button" class="ok" onclick="saveColabAccount(true)">⚡ Save &amp; Verify</button>
            <button type="button" class="sec" onclick="saveColabAccount(false)">Save Only</button>
          </div>
          <details id="acc-advanced-details" class="adv-details">
            <summary>⚙ Advanced Options (Email, COLAB_PROFILE, Tier, Compute Units, High-RAM, Pro+)</summary>
            <div class="row">
              <input id="acc-email" placeholder="Google Email (optional)">
              <input id="acc-profile" placeholder="COLAB_PROFILE (optional)">
              <select id="acc-mode"><option value="oauth_token">oauth_token (Colab API)</option><option value="colab_cli_profile">colab_cli_profile</option></select>
            </div>
            <div class="row">
              <select id="acc-tier"><option value="">Auto / Keep Verified Tier</option><option value="free">Free ($0) · 2-4 CPU</option><option value="pay_as_you_go">Pay As You Go · 3-5</option><option value="pro">Colab Pro · 3-5 (2-3 High-RAM)</option><option value="pro_plus">Colab Pro+ · 5-8 Bg</option></select>
              <input id="acc-units" type="number" step="0.1" min="0" placeholder="Compute Units (PayG)">
              <label style="font-size:12px;"><input id="acc-highram" type="checkbox"> High-RAM CPU</label>
              <label style="font-size:12px;"><input id="acc-bgexec" type="checkbox"> Background Exec (Pro+)</label>
              <button type="button" class="sec" onclick="resetAccountForm()">Clear</button>
            </div>
          </details>
        </div>

        <div class="login-pane hidden" id="login-pane-cli">
          <div class="row">
            <button type="button" class="ok" onclick="importCliProfiles()">📥 Scan &amp; Import colab-cli Profiles</button>
          </div>
          <div class="helper-box">
            <span>No local profile yet? Run in your terminal, then click Scan &amp; Import:</span>
            <code id="cli-quick-cmd">COLAB_PROFILE=acct-1 colab auth login</code>
          </div>
          <div class="row">
            <input id="cli-profile-quick" value="acct-1" placeholder="Profile name (e.g. acct-1)" oninput="updateQuickCliCmd()">
            <button type="button" class="sec" onclick="copyQuickCliCmd()">Copy Command</button>
            <button type="button" class="sec" onclick="saveQuickCliProfile()">+ Save CLI Profile</button>
          </div>
        </div>

        <table>
          <thead><tr><th>Account / Profile</th><th>Mode &amp; GPU</th><th>Tier / Runtimes</th><th>Actions</th></tr></thead>
          <tbody id="accounts-tbody"></tbody>
        </table>
      </div>

      <div class="card">
        <h2>🚀 7. GitHub Actions Self-Hosted Runner (<code>runs-on: self-hosted</code>)</h2>
        <div class="row" style="margin-bottom:8px;" id="ghr-templates-bar">
          <span style="font-size:12px;color:var(--muted);font-weight:600;">Templates:</span>
          <button type="button" class="sec tmpl-btn" id="ghr-tmpl-org_cpu" data-ghr-tmpl="org_cpu" aria-pressed="false" onclick="applyGhRunnerTemplate('org_cpu')">⚡ Org CPU</button>
          <button type="button" class="sec tmpl-btn" id="ghr-tmpl-rust_cpu" data-ghr-tmpl="rust_cpu" aria-pressed="false" onclick="applyGhRunnerTemplate('rust_cpu')">🦀 Rust CI (CPU)</button>
          <button type="button" class="sec tmpl-btn" id="ghr-tmpl-android_cpu" data-ghr-tmpl="android_cpu" aria-pressed="false" onclick="applyGhRunnerTemplate('android_cpu')">📱 Android (CPU)</button>
          <button type="button" class="sec tmpl-btn" id="ghr-tmpl-gpu_t4" data-ghr-tmpl="gpu_t4" aria-pressed="false" onclick="applyGhRunnerTemplate('gpu_t4')">🎮 GPU ML (T4)</button>
        </div>
        <div id="ghr-template-preview" class="tmpl-preview" role="status" aria-live="polite"></div>
        <div class="row">
          <input id="ghr-repo" style="flex:2;min-width:190px" placeholder="GitHub Repo (owner/repo) or Org (e.g. giauphan-kingking)" oninput="onGhRunnerRepoManualInput()">
          <select id="ghr-account" style="flex:1;min-width:160px"><option value="">(All Logged-In Accounts — Round-Robin)</option></select>
          <select id="ghr-gpu" onchange="saveGhRunnerTemplateLocal()"><option>CPU</option><option>T4</option><option>L4</option><option>A100</option><option>V100</option></select>
          <input id="ghr-count" type="number" min="1" max="32" value="2" style="width:72px" title="Number of parallel runners (1-32)" oninput="saveGhRunnerTemplateLocal()">
        </div>
        <div class="row">
          <input id="ghr-runner-token" type="password" style="flex:2;min-width:220px" placeholder="Paste GitHub Runner Token (Settings → Actions → Runners → New runner)">
          <button type="button" class="sec" onclick="pasteGhRunnerToken()">📋 Paste</button>
        </div>
        <div class="row">
          <button type="button" class="ok" onclick="saveGhRunnerTarget()">💾 Save Target</button>
          <button type="button" class="ok" onclick="launchGhRunnerOnColab()">🚀 Launch Runner(s)</button>
          <button type="button" class="sec" onclick="downloadGhRunnerNotebook()">⬇ .ipynb</button>
          <button type="button" class="sec" onclick="copyGhRunnerColabCell()">📋 Copy Cell</button>
          <button type="button" class="sec" onclick="listGhRepoRunners()">↻ List</button>
        </div>
        <div class="row" style="margin:6px 0 4px;">
          <b style="font-size:12px;color:#93c5fd;">💾 Saved Runner Targets (SQLite DB)</b>
          <button type="button" class="ok" onclick="launchAllSavedGhTargets()">🚀 Launch All Saved</button>
          <button type="button" class="sec" onclick="healSavedGhTargetsNow()" title="Check GitHub online runners via PAT and auto-boot any offline Colab workers">♻ Check &amp; Heal Now</button>
          <button type="button" class="sec" onclick="cleanColabSessionsNow()" title="Reclaim orphan [?] and offline/expired Colab sessions without touching online GitHub runners">🧹 Clean Sessions</button>
        </div>
        <table style="margin-bottom:10px;">
          <thead><tr><th>Repo / Org</th><th>Workers &amp; GPU</th><th>Actions</th></tr></thead>
          <tbody id="ghr-saved-tbody"><tr><td colspan="3">No saved targets yet — click 💾 Save Target or 💾 Save List to DB.</td></tr></tbody>
        </table>
        <div id="ghr-batch-box" style="display:none;margin-bottom:10px;">
          <div class="row" style="margin-bottom:6px;">
            <b style="font-size:12px;color:#34d399;" id="ghr-batch-summary"></b>
            <button type="button" class="sec" onclick="downloadAllBatchNotebooks()">⬇ Download All .ipynb</button>
          </div>
          <table>
            <thead><tr><th>Runner Name</th><th>Status</th><th>Quick Actions</th></tr></thead>
            <tbody id="ghr-batch-tbody"></tbody>
          </table>
        </div>
        <details class="adv-details" id="ghr-multi-details">
          <summary>📦 Multi-Repo / Personal Repos Bulk Launch (paste 1 repo + token per line)</summary>
          <textarea id="ghr-multi-text" style="min-height:84px;margin-bottom:8px;" oninput="saveMultiRepoTextLocal()" placeholder="Paste 1 personal repo or org per line (supports 'owner/repo = TOKEN [xN]' or GitHub's './config.sh --url ... --token ...'):
giauphan/my-video-agent = AXXXX_TOKEN_1 x2
giauphan/gateway-modules = AYYYY_TOKEN_2
./config.sh --url https://github.com/giauphan/other-repo --token AZZZZ_TOKEN_3"></textarea>
          <div class="row" style="margin-bottom:0;">
            <button type="button" class="ok" onclick="saveMultiRepoGhTargets()">💾 Save List to DB</button>
            <button type="button" class="ok" onclick="launchMultiRepoGhRunners()">🚀 Launch All Multi-Repo</button>
            <button type="button" class="sec" onclick="document.getElementById('ghr-multi-text').value='';saveMultiRepoTextLocal();">Clear</button>
          </div>
        </details>
        <details class="adv-details" id="ghr-options-details">
          <summary>⚙ Runner Options &amp; Optional GitHub PAT (auto-fetch token)</summary>
          <div class="row">
            <input id="ghr-name" placeholder="Runner Name (optional)" oninput="onGhRunnerNameManualInput()">
            <input id="ghr-labels" value="self-hosted,linux,colab,cpu" placeholder="Labels (comma-sep)" oninput="onGhRunnerLabelsManualInput()">
            <label style="font-size:12px;"><input type="checkbox" id="ghr-autoprov" checked> Auto-Provision Colab</label>
            <label style="font-size:12px;"><input type="checkbox" id="ghr-keepalive" checked> ♻ Keep Alive 24/7 (PAT)</label>
            <label style="font-size:12px;"><input type="checkbox" id="ghr-ephemeral"> Ephemeral (1 job)</label>
          </div>
          <div class="row" style="margin-bottom:0;">
            <input id="ghr-secret-name" value="GITHUB_TOKEN" style="max-width:150px" placeholder="PAT Secret Name">
            <input id="ghr-pat-val" type="password" style="flex:1;min-width:180px" placeholder="Optional GitHub PAT (auto-fetches token &amp; lists runners)">
            <button type="button" class="sec" onclick="saveGhRunnerPatQuick()">💾 Save PAT</button>
          </div>
        </details>
        <pre id="ghr-output" style="display:none;"></pre>
        <table>
          <thead><tr><th>GitHub Runner</th><th>Status</th><th>Labels</th></tr></thead>
          <tbody id="ghr-runners-tbody"><tr><td colspan="3">Pick a template, paste your GitHub Runner Token, and click Launch / Download .ipynb.</td></tr></tbody>
        </table>
      </div>
    </div>

    <details class="adv-details" style="margin-bottom:16px;">
      <summary>🔗 Optional: Custom GitHub Webhook ↔ Built-in DAG Pipeline Links (not needed for GitHub Actions)</summary>
      <div class="row" style="margin-top:8px;">
        <input id="gh-link-id" placeholder="Link ID (e.g. gw-ci)">
        <input id="gh-repo" placeholder="owner/repo">
        <input id="gh-pipeline" placeholder="Pipeline ID">
      </div>
      <div class="row">
        <input id="gh-accounts" placeholder="Account IDs (comma-sep, e.g. acct-1,acct-2)">
        <input id="gh-branch" value="*" placeholder="Branch filter (*, main, feat/*)">
        <input id="gh-secret" placeholder="Webhook Secret Name">
        <label style="font-size:12px;"><input type="checkbox" id="gh-autoprov"> Auto-Provision</label>
        <button onclick="saveGithubLink()">Save Link</button>
      </div>
      <table>
        <thead><tr><th>Link / Repo</th><th>Pipeline &amp; Branch</th><th>Colab Accounts</th><th>Actions</th></tr></thead>
        <tbody id="gh-links-tbody"></tbody>
      </table>
    </details>
  </div>"##;
