//! `OpenAPI` 3.1.0 specification builder and zero-CDN interactive API reference (`GET /docs`).

use serde_json::{json, Map, Value};

use crate::domain::{MODULE_ID, MODULE_NAMESPACE};

const OPENAPI_ENDPOINTS: &[(&str, &[(&str, &str)])] = &[
    (
        "/health",
        &[(
            "get",
            "Module health, OAuth readiness, quota-alert count, and aggregate Drive pool metrics",
        )],
    ),
    ("/ui", &[("get", "Dual-theme Bento web console")]),
    (
        "/config",
        &[
            ("get", "Get redacted runtime configuration"),
            (
                "post",
                "Update load-balancing strategy, reserve headroom, quota watcher interval, or OAuth client config",
            ),
        ],
    ),
    (
        "/oauth/start",
        &[("post", "Start 1-click Google Drive OAuth2 PKCE login (non-sensitive drive.file scope)")],
    ),
    (
        "/oauth/callback",
        &[("get", "Browser OAuth2 PKCE callback receiver")],
    ),
    ("/oauth/status", &[("get", "Poll OAuth2 login flow state")]),
    (
        "/oauth/exchange",
        &[("post", "Exchange authorization code or pasted callback URL")],
    ),
    (
        "/accounts",
        &[
            (
                "get",
                "List connected Google Drive accounts, live quotas, and quota-drop alerts",
            ),
            (
                "post",
                "Connect or update a Google Drive account via token or credentials JSON",
            ),
        ],
    ),
    (
        "/accounts/import-profiles",
        &[(
            "post",
            "Auto-import local rclone / CLI / Gateway Google Drive profiles",
        )],
    ),
    (
        "/accounts/sync",
        &[(
            "post",
            "Sync live /drive/v3/about storageQuota, detect plan downgrades, and auto-evacuate over-quota files",
        )],
    ),
    (
        "/accounts/drain",
        &[(
            "post",
            "Disable an expiring/downgraded Drive account and evacuate 100% of stored files (0 bytes remaining)",
        )],
    ),
    (
        "/accounts/{id}/drain",
        &[(
            "post",
            "Evacuate 100% of stored files (0 bytes remaining) off a specific Drive account",
        )],
    ),
    (
        "/accounts/alerts",
        &[("get", "List recorded Google Drive quota-downgrade alerts")],
    ),
    (
        "/accounts/alerts/clear",
        &[("post", "Dismiss all or per-account quota-downgrade alerts")],
    ),
    (
        "/accounts/refresh",
        &[("post", "Force-refresh an account's OAuth2 access token")],
    ),
    (
        "/accounts/toggle",
        &[(
            "post",
            "Enable or disable an account in the load-balancing pool",
        )],
    ),
    (
        "/accounts/{id}",
        &[("delete", "Remove a Google Drive account from the pool")],
    ),
    (
        "/storage/stats",
        &[("get", "Cluster storage utilization and strategy metrics")],
    ),
    (
        "/storage/plan",
        &[(
            "post",
            "Dry-run load-balancer candidate ranking for a prospective upload",
        )],
    ),
    (
        "/storage/rebalance",
        &[("post", "Preview or execute cross-account file rebalancing")],
    ),
    (
        "/folders",
        &[
            (
                "get",
                "List virtual folders and physical Drive folder bindings",
            ),
            (
                "post",
                "Create or update a virtual folder and placement policy",
            ),
        ],
    ),
    (
        "/folders/{id}",
        &[("delete", "Delete an empty virtual folder")],
    ),
    (
        "/files",
        &[(
            "get",
            "Search distributed files across all connected Drive accounts",
        )],
    ),
    (
        "/files/upload",
        &[(
            "post",
            "Upload file (multipart, JSON base64/text/URL, or raw binary) with automatic Drive load-balancing and failover",
        )],
    ),
    (
        "/files/{id}",
        &[
            ("get", "Get stored file metadata"),
            (
                "delete",
                "Delete file from owning Google Drive and SQLite ledger",
            ),
        ],
    ),
    (
        "/files/{id}/download",
        &[(
            "get",
            "Download stored file bytes from its assigned Drive account",
        )],
    ),
    (
        "/files/{id}/move",
        &[(
            "post",
            "Relocate stored file to another Google Drive account",
        )],
    ),
    (
        "/mcp",
        &[(
            "post",
            "Streamable HTTP JSON-RPC 2.0 MCP endpoint (13 tools)",
        )],
    ),
];

pub fn build_openapi_spec() -> Value {
    let mut paths = Map::new();
    for (route, ops) in OPENAPI_ENDPOINTS {
        let mut methods = Map::new();
        for (verb, summary) in *ops {
            methods.insert((*verb).to_owned(), json!({ "summary": summary }));
        }
        paths.insert((*route).to_owned(), Value::Object(methods));
    }

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Center Drive Storage & Quota Load-Balancer API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Central Multi-Account Google Drive OAuth2 Vault, Virtual Folder Sharder, Quota-Downgrade Watcher, and 0-Byte Account Drain Engine for Toolcase Gateway."
        },
        "servers": [{ "url": MODULE_NAMESPACE }],
        "paths": Value::Object(paths)
    })
}

pub fn render_docs_html() -> String {
    let ver = env!("CARGO_PKG_VERSION");
    format!(
        r#"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{MODULE_ID} v{ver} — API Reference</title>
<style>
  :root {{ --bg:#09090B; --panel:#15151A; --ink:#F4F4F6; --muted:#9CA3AF; --line:rgba(255,255,255,0.08); --acc:#3B82F6; }}
  body {{ margin:0; padding:32px 20px; background:var(--bg); color:var(--ink); font-family:system-ui,-apple-system,sans-serif; font-variant-numeric:tabular-nums; }}
  .wrap {{ max-width:980px; margin:0 auto; }}
  .card {{ background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:20px; margin-bottom:16px; }}
  code, pre {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; }}
  pre {{ background:#111115; padding:14px; border-radius:10px; overflow-x:auto; border:1px solid var(--line); }}
  a {{ color:var(--acc); text-decoration:none; }}
  .row {{ display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card row">
    <div>
      <h1 style="margin:0 0 6px;font-size:22px;">Center Drive Storage API Reference (v{ver})</h1>
      <div style="color:var(--muted);font-size:13px;">Namespace: <code>{MODULE_NAMESPACE}</code> · Isolated MCP: <code>/mcp/{MODULE_ID}</code></div>
    </div>
    <div style="display:flex;gap:12px;">
      <a href="{MODULE_NAMESPACE}/ui">Open Console UI</a>
      <a href="{MODULE_NAMESPACE}/openapi.json">OpenAPI 3.1 JSON</a>
    </div>
  </div>
  <div class="card">
    <h2 style="margin-top:0;font-size:16px;">Quick Load-Balanced Upload &amp; 0-Byte Account Drain Examples</h2>
    <pre>curl -X POST http://127.0.0.1:20129{MODULE_NAMESPACE}/files/upload \
  -F "folder_path=/renders/2026-12" \
  -F "placement_policy=auto_balance" \
  -F "file=@./render_01.mp4"</pre>
    <pre>curl -X POST http://127.0.0.1:20129{MODULE_NAMESPACE}/accounts/drain \
  -H "Content-Type: application/json" \
  -d '{{"account_id":"prof-expiring-5tb","dry_run":false,"disable_source":true,"force_unpin":true}}'</pre>
  </div>
  <div class="card">
    <h2 style="margin-top:0;font-size:16px;">Live OpenAPI 3.1 Specification</h2>
    <pre id="spec">Loading specification...</pre>
  </div>
</div>
<script>
fetch('{MODULE_NAMESPACE}/openapi.json').then(r=>r.json()).then(d=>{{
  document.getElementById('spec').textContent = JSON.stringify(d, null, 2);
}}).catch(()=>{{}});
</script>
</body>
</html>"#
    )
}
