//! Embedded Zero-CDN Dashboard UI Renderer.

mod scripts;
mod scripts_render;
mod styles;

use crate::rpc::html_escape;
use crate::service::ColabCronService;
use scripts::DASHBOARD_ACTIONS_JS;
use scripts_render::DASHBOARD_RENDER_JS;
use styles::DASHBOARD_CSS;

#[must_use]
pub fn render_dashboard_html(service: &ColabCronService) -> String {
    let cfg = service.get_config().unwrap_or_default();
    let version = env!("CARGO_PKG_VERSION");
    let orch_raw = if cfg.public_orchestrator_url.is_empty() {
        "https://your-tunnel.trycloudflare.com/custom/colab-cron"
    } else {
        cfg.public_orchestrator_url.as_str()
    };
    let orch_placeholder = html_escape(orch_raw);
    let head = render_head_and_header(version);
    let body_sections = render_body_sections(&orch_placeholder);
    let account_sections = render_accounts_and_github_sections();
    format!(
        "{head}\n{body_sections}\n{account_sections}\n<div class=\"toast\" id=\"toast\"></div>\n<script>{DASHBOARD_ACTIONS_JS}\n{DASHBOARD_RENDER_JS}</script>\n</body>\n</html>\n"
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
  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Colab Workers Online</div><div class="kpi-val" id="kpi-workers">-</div></div>
    <div class="kpi"><div class="kpi-label">Active Worker Slots</div><div class="kpi-val" id="kpi-slots">-</div></div>
    <div class="kpi"><div class="kpi-label">Cronjobs Enabled</div><div class="kpi-val" id="kpi-cron">-</div></div>
    <div class="kpi"><div class="kpi-label">Pipeline Runs</div><div class="kpi-val" id="kpi-runs">-</div></div>
    <div class="kpi"><div class="kpi-label">Auto Failovers</div><div class="kpi-val" id="kpi-failovers">-</div></div>
  </div>"#
    )
}

fn render_body_sections(orch_placeholder: &str) -> String {
    format!(
        r#"  <div class="card">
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
          <button class="sec" onclick="loadPreset('rust_ci')">Rust CI</button>
          <button class="sec" onclick="loadPreset('gpu_ml')">PyTorch GPU</button>
        </span>
      </h2>
      <textarea id="pipeline-json"></textarea>
      <div class="row" style="margin-top:8px;">
        <button onclick="savePipeline()">Save Pipeline</button>
      </div>
      <table>
        <thead><tr><th>Pipeline</th><th>Branch</th><th>Jobs</th><th>Actions</th></tr></thead>
        <tbody id="pipelines-tbody"></tbody>
      </table>
    </div>
  </div>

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
  </div>"#
    )
}

fn render_accounts_and_github_sections() -> &'static str {
    r#"  <div class="grid-2">
    <div class="card">
      <h2>6. Multi-Account Google Colab Logins (OAuth Login / Copy Token / COLAB_PROFILE)</h2>
      <div class="row">
        <input id="oauth-cid" placeholder="Google OAuth Client ID" oninput="this.dataset.dirty='1'">
        <input id="oauth-csec" type="password" placeholder="OAuth Client Secret (optional)">
        <button class="sec" onclick="saveOAuthConfig()">Save OAuth Config</button>
        <button class="ok" onclick="startGoogleOAuthLogin()">🔐 Login with Google</button>
        <button class="sec" onclick="importCliProfiles()">📥 Import colab-cli</button>
      </div>
      <div class="row">
        <input id="acc-id" placeholder="Account ID (e.g. acct-1)">
        <input id="acc-email" placeholder="Google Email (optional)">
        <input id="acc-profile" placeholder="COLAB_PROFILE">
        <select id="acc-mode"><option value="oauth_token">oauth_token (Colab API)</option><option value="colab_cli_profile">colab_cli_profile</option></select>
      </div>
      <div class="row">
        <input id="acc-token" type="password" placeholder="OAuth Access Token (write-only)">
        <select id="acc-gpu"><option>CPU</option><option>T4</option><option>L4</option><option>A100</option><option>V100</option><option>TPU_V2</option></select>
        <select id="acc-tier"><option value="">Auto / Keep Verified Tier</option><option value="free">Free ($0) · 2-4 CPU</option><option value="pay_as_you_go">Pay As You Go · 3-5</option><option value="pro">Colab Pro · 3-5 (2-3 High-RAM)</option><option value="pro_plus">Colab Pro+ · 5-8 Bg</option></select>
      </div>
      <div class="row">
        <input id="acc-units" type="number" step="0.1" min="0" placeholder="Compute Units (PayG)">
        <label style="font-size:12px;"><input id="acc-highram" type="checkbox"> High-RAM CPU</label>
        <label style="font-size:12px;"><input id="acc-bgexec" type="checkbox"> Background Exec (Pro+)</label>
        <button onclick="saveColabAccount()">Save Account</button>
      </div>
      <table>
        <thead><tr><th>Account / Profile</th><th>Mode &amp; GPU</th><th>Tier / Runtimes</th><th>Actions</th></tr></thead>
        <tbody id="accounts-tbody"></tbody>
      </table>
    </div>

    <div class="card">
      <h2>7. GitHub Self-Hosted Repo ↔ Colab Account Links</h2>
      <div class="row">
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
    </div>
  </div>
</div>"#
}
