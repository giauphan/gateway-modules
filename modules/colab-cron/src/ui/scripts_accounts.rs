//! Embedded Zero-CDN Dashboard JavaScript: Easy Multi-Account Colab Login Helpers.

pub const DASHBOARD_ACCOUNTS_JS: &str = r#"
let LAST_ACCOUNTS = [];
let OAUTH_CONFIGURED = false;
let ACCOUNT_MODE_USER_SELECTED = false;
let PENDING_OAUTH_STATE = '';
let PENDING_OAUTH_URL = '';
let PENDING_OAUTH_FLOW_MODE = '';
let OAUTH_START_SEQ = 0;
let OAUTH_POLL_TIMER = null;

function stopOAuthPoll() {
  if (OAUTH_POLL_TIMER !== null) {
    clearInterval(OAUTH_POLL_TIMER);
    OAUTH_POLL_TIMER = null;
  }
}

function clearPendingOAuthUi(expectedState) {
  if (expectedState && PENDING_OAUTH_STATE !== expectedState) return;
  stopOAuthPoll();
  const codeEl = document.getElementById('oauth-code-input');
  if (codeEl) codeEl.value = '';
  const box = document.getElementById('oauth-link-box');
  if (box) box.style.display = 'none';
  const oauthAccEl = document.getElementById('oauth-acc-id');
  if (oauthAccEl) oauthAccEl.value = '';
  PENDING_OAUTH_STATE = '';
  PENDING_OAUTH_URL = '';
  PENDING_OAUTH_FLOW_MODE = '';
}

function startOAuthStatusPoll(attemptState) {
  stopOAuthPoll();
  if (!attemptState) return;
  const startedAt = Date.now();
  OAUTH_POLL_TIMER = setInterval(async () => {
    if (PENDING_OAUTH_STATE !== attemptState || Date.now() - startedAt > 180000) {
      stopOAuthPoll();
      return;
    }
    try {
      const st = await getJson('/oauth/status?state=' + encodeURIComponent(attemptState));
      if (PENDING_OAUTH_STATE !== attemptState) {
        stopOAuthPoll();
        return;
      }
      if (st.status === 'completed') {
        clearPendingOAuthUi(attemptState);
        const label = st.email ? `${st.account_id || ''} (${st.email})` : (st.account_id || 'account');
        toast(`✅ Connected Google account ${label}`);
        await refreshAll();
      } else if (st.status === 'not_found') {
        stopOAuthPoll();
      }
    } catch (_) {}
  }, 2000);
}

function switchAccountLoginMode(mode, userInitiated) {
  if (userInitiated) ACCOUNT_MODE_USER_SELECTED = true;
  for (const m of ['token', 'oauth', 'cli']) {
    const btn = document.getElementById('login-mode-btn-' + m);
    const pane = document.getElementById('login-pane-' + m);
    if (btn) btn.classList.toggle('active', m === mode);
    if (pane) pane.classList.toggle('hidden', m !== mode);
  }
  if (mode === 'oauth') syncOAuthRedirectUri();
  if (mode === 'cli') updateQuickCliCmd();
}

function getOAuthRedirectUri() {
  return `${window.location.origin}${BASE}/oauth/callback`;
}

function syncOAuthRedirectUri() {
  const el = document.getElementById('oauth-redirect-uri-preview');
  if (el) el.textContent = getOAuthRedirectUri();
}

async function copyTextWithToast(text, label, isSensitive) {
  if (!text) {
    toast('Nothing to copy');
    return;
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      toast(label || 'Copied to clipboard');
      return;
    }
  } catch (_) {}
  toast(isSensitive ? 'Clipboard unavailable — copy failed (token hidden)' : text);
}

function copyOAuthRedirectUri() {
  copyTextWithToast(getOAuthRedirectUri(), 'Copied Authorized Redirect URI');
}

function copyGcloudTokenCmd() {
  copyTextWithToast('gcloud auth print-access-token', 'Copied: gcloud auth print-access-token');
}

function updateQuickCliCmd() {
  const inp = document.getElementById('cli-profile-quick');
  const out = document.getElementById('cli-quick-cmd');
  if (!out) return;
  const prof = (inp ? inp.value.trim() : '') || 'acct-1';
  const safeProf = /^[A-Za-z0-9@._-]+$/.test(prof) ? prof : `'${prof.replace(/'/g, "'\"'\"'")}'`;
  out.textContent = `COLAB_PROFILE=${safeProf} colab auth login`;
}

function copyQuickCliCmd() {
  updateQuickCliCmd();
  const out = document.getElementById('cli-quick-cmd');
  copyTextWithToast(out ? out.textContent : '', 'Copied colab-cli login command');
}

async function saveQuickCliProfile() {
  try {
    const prof = (document.getElementById('cli-profile-quick').value || '').trim() || 'acct-1';
    const gpu = (document.getElementById('acc-gpu') || {}).value || 'T4';
    const res = await postJson('/accounts/upsert', {
      colab_profile: prof,
      auth_mode: 'colab_cli_profile',
      preferred_gpu: gpu
    });
    toast(`Saved CLI profile account ${res.account.id}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function pasteColabToken() {
  try {
    if (!navigator.clipboard || !navigator.clipboard.readText) {
      toast('Clipboard paste unavailable — press Ctrl+V in the token box');
      return;
    }
    const text = (await navigator.clipboard.readText() || '').trim();
    if (!text) {
      toast('Clipboard is empty');
      return;
    }
    const tokEl = document.getElementById('acc-token');
    if (tokEl) tokEl.value = text;
    if (text.startsWith('{')) {
      try {
        const parsed = JSON.parse(text);
        const email = parsed.email || parsed.account || '';
        const emailEl = document.getElementById('acc-email');
        if (email && emailEl) emailEl.value = email;
        toast('Pasted JSON credentials — click Save & Verify');
        return;
      } catch (_) {}
    }
    toast('Pasted token — click Save & Verify');
  } catch (e) {
    toast('Clipboard blocked — press Ctrl+V in the token box');
  }
}

function toggleTokenVisibility() {
  const el = document.getElementById('acc-token');
  if (!el) return;
  el.type = el.type === 'password' ? 'text' : 'password';
}

function resetAccountForm() {
  for (const id of ['acc-id', 'acc-email', 'acc-profile', 'acc-token', 'acc-units']) {
    const el = document.getElementById(id);
    if (el) el.value = '';
  }
  const modeEl = document.getElementById('acc-mode');
  if (modeEl) modeEl.value = 'oauth_token';
  const tierEl = document.getElementById('acc-tier');
  if (tierEl) tierEl.value = '';
  const hrEl = document.getElementById('acc-highram');
  if (hrEl) hrEl.checked = false;
  const bgEl = document.getElementById('acc-bgexec');
  if (bgEl) bgEl.checked = false;
}

function editColabAccount(id) {
  const acc = LAST_ACCOUNTS.find(a => a.id === id);
  if (!acc) {
    toast('Account not found in current list');
    return;
  }
  switchAccountLoginMode('token', true);
  document.getElementById('acc-id').value = acc.id || '';
  document.getElementById('acc-email').value = acc.email || '';
  document.getElementById('acc-profile').value = acc.colab_profile || '';
  document.getElementById('acc-mode').value = acc.auth_mode || 'oauth_token';
  document.getElementById('acc-token').value = '';
  document.getElementById('acc-gpu').value = acc.preferred_gpu || 'CPU';
  document.getElementById('acc-tier').value = ['free', 'pay_as_you_go', 'pro', 'pro_plus'].includes(acc.subscription_tier) ? acc.subscription_tier : '';
  document.getElementById('acc-units').value = acc.compute_units != null ? String(acc.compute_units) : '';
  document.getElementById('acc-highram').checked = !!(acc.session_policy && acc.session_policy.high_ram);
  document.getElementById('acc-bgexec').checked = !!(acc.session_policy && acc.session_policy.background_execution_enabled);
  const adv = document.getElementById('acc-advanced-details');
  if (adv) adv.open = true;
  toast(`Editing ${id} (leave token blank to keep existing token)`);
}

async function saveColabAccount(autoVerify) {
  try {
    const rawUnits = document.getElementById('acc-units').value.trim();
    const tierVal = document.getElementById('acc-tier').value;
    const rawId = document.getElementById('acc-id').value.trim();
    const authMode = document.getElementById('acc-mode').value;
    const rawTok = document.getElementById('acc-token').value.trim();
    const payload = {
      email: document.getElementById('acc-email').value.trim() || null,
      colab_profile: document.getElementById('acc-profile').value.trim(),
      auth_mode: authMode,
      access_token: rawTok || null,
      preferred_gpu: document.getElementById('acc-gpu').value,
      compute_units: rawUnits ? Number(rawUnits) : null,
      high_ram: document.getElementById('acc-highram').checked,
      background_execution: document.getElementById('acc-bgexec').checked
    };
    if (rawId) payload.id = rawId;
    if (tierVal) payload.subscription_tier = tierVal;
    const saved = await postJson('/accounts/upsert', payload);
    const savedId = saved.account ? saved.account.id : rawId;
    const tokEl = document.getElementById('acc-token');
    if (tokEl && tokEl.value.trim() === rawTok) tokEl.value = '';
    if (autoVerify && savedId && authMode === 'oauth_token' && (rawTok || (saved.account && saved.account.has_access_token))) {
      try {
        const vRes = await postJson('/accounts/verify', { account_id: savedId });
        toast(`Connected & verified ${savedId} (${vRes.account.subscription_tier})`);
      } catch (ve) {
        toast(`Saved ${savedId} (verify skipped: ${ve.message})`);
      }
    } else {
      toast(`Colab account ${savedId} saved`);
    }
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function verifyAccount(id) {
  try {
    const res = await postJson('/accounts/verify', { account_id: id });
    toast(`Verified ${id}: ${res.account.subscription_tier}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function provisionRuntime(id) {
  try {
    const res = await postJson('/accounts/runtimes/provision', { account_id: id });
    toast(`Provisioned ${res.runtime.name}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function deleteAccount(id) {
  try {
    await postJson('/accounts/delete', { account_id: id });
    toast(`Deleted account ${id}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function saveOAuthConfig() {
  try {
    const cidEl = document.getElementById('oauth-cid');
    const csecEl = document.getElementById('oauth-csec');
    const cid = cidEl.value.trim();
    const csec = csecEl.value.trim();
    const patch = {};
    if (cid) patch.oauth_client_id = cid;
    if (csec) patch.oauth_client_secret = csec;
    if (!Object.keys(patch).length) {
      toast('Enter a Client ID or Client Secret to update');
      return;
    }
    await postJson('/config', patch);
    csecEl.value = '';
    delete cidEl.dataset.dirty;
    toast('OAuth2 client config saved — click Login with Google');
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function startGoogleOAuthLogin() {
  const mySeq = ++OAUTH_START_SEQ;
  try {
    const oauthAccEl = document.getElementById('oauth-acc-id');
    const accId = (oauthAccEl && oauthAccEl.value.trim()) || '';
    const oauthGpuEl = document.getElementById('oauth-gpu');
    const gpu = (oauthGpuEl && oauthGpuEl.value) || 'T4';
    const redirectUri = getOAuthRedirectUri();
    const payload = { redirect_uri: redirectUri, preferred_gpu: gpu };
    if (accId) payload.account_id = accId;
    const res = await postJson('/oauth/start', payload);
    if (mySeq !== OAUTH_START_SEQ) return;
    const oauth = res.oauth || {};
    PENDING_OAUTH_STATE = oauth.state || '';
    PENDING_OAUTH_URL = oauth.auth_url || '';
    PENDING_OAUTH_FLOW_MODE = oauth.flow_mode || 'remote';

    const box = document.getElementById('oauth-link-box');
    const step1Label = document.getElementById('oauth-step1-label');
    const link = document.getElementById('oauth-auth-link');
    const urlRow = document.getElementById('oauth-url-row');
    const preview = document.getElementById('oauth-auth-url-preview');
    const codeStep = document.getElementById('oauth-code-step');
    const codeInput = document.getElementById('oauth-code-input');
    if (link) link.href = PENDING_OAUTH_URL;
    if (preview) preview.textContent = PENDING_OAUTH_URL;
    if (codeInput) codeInput.value = '';
    if (box) box.style.display = 'block';

    if (oauth.flow_mode === 'popup') {
      if (step1Label) step1Label.textContent = '⏳ Waiting for Google Sign-In (auto-completes)...';
      if (urlRow) urlRow.style.display = 'none';
      if (codeStep) codeStep.style.display = 'none';
      const popup = window.open(PENDING_OAUTH_URL, 'colab_oauth', 'width=540,height=680');
      startOAuthStatusPoll(PENDING_OAUTH_STATE);
      toast(popup ? 'Sign in with Google — will auto-connect!' : 'Popup blocked — click "Open Google Login ↗" below');
    } else {
      stopOAuthPoll();
      if (step1Label) step1Label.textContent = 'Step 1 (Remote host):';
      if (urlRow) urlRow.style.display = 'block';
      if (codeStep) codeStep.style.display = 'flex';
      toast('Login link ready! Open it, sign in, then paste the code below');
    }
  } catch (e) {
    if (mySeq !== OAUTH_START_SEQ) return;
    if (String(e.message || '').includes('oauth_client_id')) {
      const setup = document.getElementById('oauth-setup-details');
      if (setup) setup.open = true;
      const cidEl = document.getElementById('oauth-cid');
      if (cidEl) cidEl.focus();
      toast('Configure OAuth Client ID below or switch to Quick Token mode');
    } else {
      toast('Error: ' + e.message);
    }
  }
}

function copyCurrentOAuthLink() {
  copyTextWithToast(PENDING_OAUTH_URL, 'Copied Google login link');
}

async function pasteOAuthCode() {
  try {
    if (!navigator.clipboard || !navigator.clipboard.readText) {
      toast('Press Ctrl+V in the code box');
      return;
    }
    const text = (await navigator.clipboard.readText() || '').trim();
    const el = document.getElementById('oauth-code-input');
    if (el && text) {
      el.value = text;
      toast('Pasted code — click Complete Login');
    } else {
      toast('Clipboard is empty');
    }
  } catch (_) {
    toast('Clipboard blocked — press Ctrl+V in the code box');
  }
}

async function completeOAuthCodeLogin() {
  const attemptState = PENDING_OAUTH_STATE;
  try {
    const codeEl = document.getElementById('oauth-code-input');
    const code = codeEl ? codeEl.value.trim() : '';
    if (!code) {
      toast('Paste the authorization code from Google first');
      return;
    }
    const res = await postJson('/oauth/exchange', {
      state: attemptState,
      code
    });
    const acc = res.account || {};
    clearPendingOAuthUi(attemptState);
    toast(`Connected Google account ${acc.id || ''}${acc.email ? ' (' + acc.email + ')' : ''}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function importCliProfiles() {
  try {
    const res = await postJson('/accounts/import-cli', {});
    if (res.count === 0 && res.hint) {
      toast(res.hint);
    } else {
      toast(`Imported ${res.count} colab-cli profile(s)`);
    }
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}

async function copyAccountToken(id) {
  try {
    const res = await postJson('/accounts/token', { account_id: id });
    const hasTok = Boolean(res.bundle.access_token);
    const tok = res.bundle.access_token || res.bundle.cli_login_cmd;
    await copyTextWithToast(
      tok,
      hasTok ? `Copied access token for ${id}` : 'No OAuth token; copied CLI login cmd',
      hasTok
    );
  } catch (e) { toast('Error: ' + e.message); }
}

async function copyCliLoginCmd(id) {
  try {
    const res = await postJson('/accounts/token', { account_id: id });
    await copyTextWithToast(res.bundle.cli_login_cmd, `Copied: ${res.bundle.cli_login_cmd}`);
  } catch (e) { toast('Error: ' + e.message); }
}

async function refreshAccountToken(id) {
  try {
    await postJson('/accounts/refresh', { account_id: id });
    toast(`Refreshed OAuth token for ${id}`);
    await refreshAll();
  } catch (e) { toast('Error: ' + e.message); }
}
"#;
