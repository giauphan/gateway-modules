"""
Self-contained HTML5 Web UI for Meta Business Suite / Facebook Creator Studio Adapter.
Clean Architecture Layer: Presentation Layer.
"""

import html
import json
import re
from typing import Any, Dict, Optional

from .client import build_masked_config_view, load_module_config
from .domain import DEFAULT_TRANSLATED_LANGUAGES, MODULE_VERSION, parse_bool
from .ui_assets import UI_CSS, UI_JS


_UI_NAMESPACE_RE = re.compile(r"^/[A-Za-z0-9/_-]*$")


def safe_json_for_script(value: Any) -> str:
    """
    Serializes a value as JSON safe for embedding inside an HTML <script> block.
    Escapes <, >, &, ', U+2028, and U+2029 so values containing '</script>' or '<!--'
    can never break out of <script> tags.
    """
    return (
        json.dumps(value, ensure_ascii=True, allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("'", "\\u0027")
    )



def _normalize_ui_namespace(namespace: Optional[str]) -> str:
    if namespace is None:
        return "/custom/facebook"
    raw = str(namespace).strip()
    if not raw or "\\" in raw or "\r" in raw or "\n" in raw or "\x00" in raw:
        return "/custom/facebook"
    if "://" in raw or raw.startswith("//") or ":" in raw:
        return "/custom/facebook"
    candidate = "/" + raw.lstrip("/")
    candidate = re.sub(r"/+", "/", candidate).rstrip("/")
    if not candidate or candidate == "/":
        return "/custom/facebook"
    if ".." in candidate.split("/") or not _UI_NAMESPACE_RE.match(candidate):
        return "/custom/facebook"
    return candidate


def render_module_ui_html(
    namespace: str = "/custom/facebook",
    cfg: Optional[Dict[str, Any]] = None,
) -> str:
    raw_ns = _normalize_ui_namespace(namespace)
    clean_ns = html.escape(raw_ns, quote=True)
    ns_js = safe_json_for_script(raw_ns)
    active_cfg = cfg if isinstance(cfg, dict) else load_module_config()
    masked = build_masked_config_view(active_cfg)
    initial_state_js = safe_json_for_script({
        "namespace": raw_ns,
        "version": MODULE_VERSION,
        "base_url": str(masked.get("base_url") or "https://business.facebook.com"),
        "configured": bool(parse_bool(masked.get("configured"), default=False)),
    })

    base_url = html.escape(str(masked.get("base_url") or "https://business.facebook.com"), quote=True)
    try:
        enabled = bool(parse_bool(masked.get("enabled"), default=True))
    except ValueError:
        enabled = True
    try:
        auto_translate = bool(parse_bool(masked.get("auto_translate"), default=True))
    except ValueError:
        auto_translate = True
    try:
        configured = bool(parse_bool(masked.get("configured"), default=False))
    except ValueError:
        configured = False

    user_id = html.escape(str(masked.get("user_id") or "not set"), quote=True)
    actor_id = html.escape(str(masked.get("actor_id") or "not set"), quote=True)
    target_id = html.escape(str(masked.get("target_id") or "not set"), quote=True)
    business_id = html.escape(str(masked.get("business_id") or "not set"), quote=True)
    masked_dtsg = html.escape(str(masked.get("masked_fb_dtsg") or "not set"), quote=True)
    masked_cookie = html.escape(str(masked.get("masked_cookie") or "not set"), quote=True)
    masked_token = html.escape(str(masked.get("masked_access_token") or "not set"), quote=True)
    version_html = html.escape(MODULE_VERSION, quote=True)

    badge_text = "Configured" if configured else "Not Configured"
    badge_class = "badge-ok" if configured else "badge-warn"
    enabled_text = "Enabled" if enabled else "Disabled"
    enabled_class = "badge-ok" if enabled else "badge-warn"
    dub_text = "Auto-Dub ON (14 langs)" if auto_translate else "Auto-Dub OFF"

    lang_chips = "\n".join(
        f'<label class="lang-chip"><input type="checkbox" class="dub-lang-chk" value="{html.escape(code, quote=True)}" checked> {html.escape(code, quote=True)}</label>'
        for code in DEFAULT_TRANSLATED_LANGUAGES
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Meta Business Suite / Facebook Creator Studio</title>
<style>{UI_CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <h1>ⓕ Meta Business Suite / Creator Studio</h1>
      <span class="badge badge-info">v{version_html}</span>
      <span class="badge {badge_class}" id="cfg-badge">{badge_text}</span>
    </div>
    <nav class="nav-links" aria-label="Dashboard sections">
      <a class="nav-link" href="#overview">Overview</a>
      <a class="nav-link" href="#har-import">HAR Import</a>
      <a class="nav-link" href="#credentials">Credentials</a>
      <a class="nav-link" href="#studio">Publish Studio</a>
      <a class="nav-link" href="#scopes">Scopes &amp; Token</a>
      <a class="nav-link" href="/dashboard#provider-settings">← Gateway</a>
    </nav>
  </div>
</header>

<div class="container">
  <section id="overview" class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">Module Status</div>
      <div class="kpi-val"><span class="badge {enabled_class}">{enabled_text}</span></div>
      <div class="kpi-sub">Namespace: <code>{clean_ns}</code></div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Active Actor / Page</div>
      <div class="kpi-val">{actor_id}</div>
      <div class="kpi-sub">Target: <code>{target_id}</code></div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Comet CSRF (fb_dtsg)</div>
      <div class="kpi-val">{masked_dtsg}</div>
      <div class="kpi-sub">jazoest: {'derived' if masked.get('has_jazoest') else 'pending'} · lsd: {'set' if masked.get('has_lsd') else 'unset'}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Page Access Token</div>
      <div class="kpi-val">{masked_token}</div>
      <div class="kpi-sub">{'Direct Graph API ready' if masked.get('has_access_token') else 'Auto-discovered from cookie'}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Auto-Translate Dubbing</div>
      <div class="kpi-val">{dub_text}</div>
      <div class="kpi-sub">Multi-language composer audio</div>
    </div>
  </section>

  <section id="har-import" class="card">
    <div class="card-header">
      <h2>1. Import HAR Capture (download-facebook.har)</h2>
      <code>POST {clean_ns}/v1/config/har</code>
    </div>
    <div class="dropzone" id="har-dropzone" onclick="document.getElementById('har-file').click()">
      <p style="margin-bottom: 6px; font-weight: 600;">Click or drop <code>download-facebook.har</code> here</p>
      <p class="hint">Auto-extracts <code>user_id</code>, <code>actor_id</code>, <code>target_id</code>, <code>__bid</code>, <code>fb_dtsg</code>, <code>jazoest</code>, <code>lsd</code>, and session cookie.</p>
      <input type="file" id="har-file" accept=".har,.json" style="display: none">
    </div>
    <div id="har-status" class="msg"></div>
  </section>

  <section id="credentials" class="card">
    <div class="card-header">
      <h2>2. Meta Business Suite Credentials &amp; Parameters</h2>
      <span class="badge {badge_class}">{badge_text}</span>
    </div>
    <form id="fb-cfg-form">
      <div class="grid-2">
        <div class="field">
          <label for="base_url">Base URL</label>
          <input type="text" id="base_url" name="base_url" value="{base_url}">
        </div>
        <div class="grid-2">
          <div class="field">
            <label for="enabled">Module Status</label>
            <select id="enabled" name="enabled">
              <option value="true" {'selected' if enabled else ''}>Enabled</option>
              <option value="false" {'' if enabled else 'selected'}>Disabled</option>
            </select>
          </div>
          <div class="field">
            <label for="auto_translate">Default Auto-Translate</label>
            <select id="auto_translate" name="auto_translate">
              <option value="true" {'selected' if auto_translate else ''}>Enabled (14 langs)</option>
              <option value="false" {'' if auto_translate else 'selected'}>Disabled</option>
            </select>
          </div>
        </div>
      </div>
      <div class="grid-2">
        <div class="field">
          <label for="user_id">Facebook User ID (__user)</label>
          <input type="text" id="user_id" name="user_id" placeholder="{user_id}">
          <p class="hint">Current: <code>{user_id}</code></p>
        </div>
        <div class="field">
          <label for="actor_id">Actor ID (av)</label>
          <input type="text" id="actor_id" name="actor_id" placeholder="{actor_id}">
          <p class="hint">Current: <code>{actor_id}</code></p>
        </div>
      </div>
      <div class="grid-2">
        <div class="field">
          <label for="target_id">Default Target Page ID</label>
          <input type="text" id="target_id" name="target_id" placeholder="{target_id}">
          <p class="hint">Current: <code>{target_id}</code></p>
        </div>
        <div class="field">
          <label for="business_id">Business ID (__bid)</label>
          <input type="text" id="business_id" name="business_id" placeholder="{business_id}">
          <p class="hint">Current: <code>{business_id}</code></p>
        </div>
      </div>
      <div class="grid-2">
        <div class="field">
          <label for="fb_dtsg">Anti-CSRF Token (fb_dtsg)</label>
          <input type="password" id="fb_dtsg" name="fb_dtsg" placeholder="Leave empty to keep existing token">
          <p class="hint">Current: <code>{masked_dtsg}</code></p>
        </div>
        <div class="field">
          <label for="access_token">Page Access Token (optional override)</label>
          <input type="password" id="access_token" name="access_token" placeholder="EAAB... (leave empty to keep existing)">
          <p class="hint">Current: <code>{masked_token}</code></p>
        </div>
      </div>
      <div class="field">
        <label for="cookie">Session Cookie</label>
        <textarea id="cookie" name="cookie" rows="2" placeholder="Leave empty to keep existing cookie"></textarea>
        <p class="hint">Current: <code>{masked_cookie}</code></p>
      </div>
      <div class="row-flex" style="margin-top: 12px;">
        <button type="submit" class="btn">Save Configuration</button>
        <button type="button" class="btn btn-secondary" onclick="location.reload()">Refresh Status</button>
      </div>
      <div id="cfg-status" class="msg"></div>
    </form>
  </section>

  <section id="studio" class="card">
    <div class="card-header">
      <h2>3. Creator Publish Studio (Feed, Reels, Stories &amp; Delete)</h2>
      <code>POST {clean_ns}/v1/publish</code>
    </div>
    <div class="tab-bar">
      <button type="button" class="btn btn-secondary btn-sm tab-btn studio-tab active" onclick="switchStudioTab('video', this)">🎬 Reel / Story / Video</button>
      <button type="button" class="btn btn-secondary btn-sm tab-btn studio-tab" onclick="switchStudioTab('feed', this)">📝 Text Feed Post</button>
      <button type="button" class="btn btn-secondary btn-sm tab-btn studio-tab" onclick="switchStudioTab('delete', this)">🗑️ Delete Object</button>
    </div>

    <div id="tab-video" class="tab-panel studio-panel active">
      <div class="grid-2">
        <div class="field">
          <label for="pubVideoType">Publish Type</label>
          <select id="pubVideoType">
            <option value="REEL">FACEBOOK_REELS (REEL)</option>
            <option value="STORY">FACEBOOK_STORIES (STORY)</option>
            <option value="FEED">FACEBOOK_NEWS_FEED (FEED)</option>
          </select>
        </div>
        <div class="field">
          <label for="pubVideoTarget">Target Page ID (optional override)</label>
          <input type="text" id="pubVideoTarget" placeholder="Uses default target_id if blank">
        </div>
      </div>
      <div class="grid-2">
        <div class="field">
          <label for="pubVideoTitle">Video / Reel Title</label>
          <input type="text" id="pubVideoTitle" placeholder="New Reel">
        </div>
        <div class="field">
          <label for="pubVideoSchedule">Schedule Time (optional, local time)</label>
          <input type="datetime-local" id="pubVideoSchedule">
        </div>
      </div>
      <div class="field">
        <label for="pubVideoDesc">Description / Caption</label>
        <textarea id="pubVideoDesc" rows="2" placeholder="Write caption, hashtags, or summary..."></textarea>
      </div>
      <div class="grid-2">
        <div class="field">
          <label for="pubVideoPath">Server File Path (within FACEBOOK_SUITE_MEDIA_DIR or media/)</label>
          <input type="text" id="pubVideoPath" placeholder="media/reel.mp4">
        </div>
        <div class="field">
          <label for="pubVideoFile">Or Select Local Video File (base64 upload)</label>
          <input type="file" id="pubVideoFile" accept="video/mp4,video/*">
        </div>
      </div>
      <div class="field">
        <label class="row-flex" style="cursor:pointer;">
          <input type="checkbox" id="pubAutoTranslate" style="width:auto;" {'checked' if auto_translate else ''}>
          <span>Enable Multi-Language Auto-Translate &amp; AI Dubbing</span>
        </label>
        <div class="lang-grid">{lang_chips}</div>
      </div>
      <button type="button" class="btn" onclick="publishVideoOrReel(this)">🚀 Upload &amp; Publish Video</button>
    </div>

    <div id="tab-feed" class="tab-panel studio-panel">
      <div class="grid-2">
        <div class="field">
          <label for="pubFeedTarget">Target Page ID (optional override)</label>
          <input type="text" id="pubFeedTarget" placeholder="Uses default target_id if blank">
        </div>
        <div class="field">
          <label for="pubFeedSchedule">Schedule Time (optional)</label>
          <input type="datetime-local" id="pubFeedSchedule">
        </div>
      </div>
      <div class="field">
        <label for="pubFeedMessage">Feed Status Message</label>
        <textarea id="pubFeedMessage" rows="3" placeholder="Share an update to your Facebook Page..."></textarea>
      </div>
      <button type="button" class="btn" onclick="publishFeedStatus(this)">📣 Publish Feed Status</button>
    </div>

    <div id="tab-delete" class="tab-panel studio-panel">
      <div class="row-flex">
        <input type="text" id="delObjectId" placeholder="Facebook Post ID or Video ID to delete" style="flex:1;min-width:240px;">
        <button type="button" class="btn btn-danger" onclick="deletePublishedObject(this)">🗑️ Delete Object</button>
      </div>
    </div>

    <div style="margin-top:14px;">
      <label>Studio Response</label>
      <pre id="studio-output" class="out-box">Publish results will appear here.</pre>
    </div>
  </section>

  <section id="scopes" class="card">
    <div class="card-header">
      <h2>4. Active Scopes, Page Token &amp; Diagnostics</h2>
      <code>GET {clean_ns}/v1/scopes</code>
    </div>
    <p class="hint" style="margin-bottom: 12px;">Inspects connected Facebook Pages, Creator Studio rights, Page Access Token discovery, and live health.</p>
    <div class="row-flex" style="margin-bottom: 12px;">
      <button type="button" class="btn btn-secondary" onclick="fetchScopes()">Check Scopes</button>
      <button type="button" class="btn btn-secondary" onclick="discoverPageToken()">🔑 Discover Page Token</button>
      <button type="button" class="btn btn-secondary" onclick="probeHealth()">🩺 Health Check</button>
    </div>
    <div id="scopes-cards" style="margin-bottom:10px;"></div>
    <pre id="scopes-box" class="out-box">Click "Check Scopes" to inspect live connected identities.</pre>
  </section>
</div>

<div id="toast" role="status" aria-live="polite"></div>
<script>
  const NS = {ns_js};
  const FB_UI_STATE = {initial_state_js};
{UI_JS}
</script>
</body>
</html>"""
