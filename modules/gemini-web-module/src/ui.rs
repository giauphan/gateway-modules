//! Embedded Zero-CDN Dashboard UI for `gemini-web-module`.

use crate::domain::{GeminiConfig, GeminiTask, PHYSICAL_TABLE_TASK};

pub fn render_dashboard_html(mount: &str, cfg: &GeminiConfig, tasks: &[GeminiTask]) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let cookie_badge = if cfg.cookie.trim().is_empty() {
        "<span class='badge warn'>No Cookie</span>"
    } else {
        "<span class='badge ok'>Cookie Set</span>"
    };
    let at_badge = if cfg.at_token.trim().is_empty() {
        "<span class='badge warn'>No XSRF (at)</span>"
    } else {
        "<span class='badge ok'>XSRF Ready</span>"
    };

    let mut rows = String::with_capacity(tasks.len() * 256);
    for t in tasks {
        let result_preview = t
            .result_text
            .as_deref()
            .or(t.error_message.as_deref())
            .unwrap_or("-");
        rows.push_str(&format!(
            "<tr>
                <td><code>{}</code></td>
                <td>{}</td>
                <td><span class='badge'>{}</span></td>
                <td><code>{}</code></td>
                <td>{}</td>
                <td><button onclick=\"runTask('{}')\">Run</button> <button onclick=\"delTask('{}')\">Delete</button></td>
            </tr>",
            escape_html(&t.id),
            escape_html(&t.title),
            escape_html(t.status.as_str()),
            escape_html(t.conversation_id.as_deref().unwrap_or("-")),
            escape_html(&truncate_chars(result_preview, 90)),
            escape_html(&t.id),
            escape_html(&t.id),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan='6'>No tasks in table yet.</td></tr>");
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Gemini Web Module v{version}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:18px;margin-bottom:18px}}
h1,h2{{margin:0 0 12px 0}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;background:#334155;font-size:12px}}
.badge.ok{{background:#065f46;color:#a7f3d0}}
.badge.warn{{background:#7c2d12;color:#fed7aa}}
input,textarea{{width:100%;box-sizing:border-box;background:#0f172a;color:#e2e8f0;border:1px solid #475569;border-radius:6px;padding:8px;margin:6px 0}}
button{{background:#2563eb;color:#fff;border:none;border-radius:6px;padding:8px 14px;cursor:pointer}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{border-bottom:1px solid #334155;padding:8px;text-align:left;vertical-align:top}}
</style>
</head>
<body>
  <div class="card">
    <h1>✨ Gemini Web Module <code>v{version}</code></h1>
    <p>Table: <code>{PHYSICAL_TABLE_TASK}</code> &bull; Model: <code>{}</code> &bull; AuthUser: <code>{}</code> &bull; {cookie_badge} {at_badge}</p>
  </div>
  <div class="card">
    <h2>Import HAR Capture</h2>
    <input id="harPath" value="/home/ubuntu/Downloads/gemini.google.com.har" />
    <button onclick="importHar()">Import HAR &amp; Seed Tasks</button>
    <pre id="harOut"></pre>
  </div>
  <div class="card">
    <h2>Create / Run Task</h2>
    <input id="taskTitle" placeholder="Task title (optional)" />
    <textarea id="taskPrompt" rows="3" placeholder="Prompt for Gemini Web..."></textarea>
    <button onclick="createTask()">Create Task</button>
  </div>
  <div class="card">
    <h2>Tasks ({})</h2>
    <table>
      <thead><tr><th>ID</th><th>Title</th><th>Status</th><th>Conversation</th><th>Result</th><th>Actions</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
<script>
const BASE = "{mount}";
function showErr(msg) {{
  document.getElementById('harOut').textContent = msg;
}}
async function importHar() {{
  const har_path = document.getElementById('harPath').value;
  const r = await fetch(BASE + '/har/import', {{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify({{har_path,seed_tasks:true}})}});
  const txt = await r.text();
  showErr(txt);
  if (r.ok) location.reload();
}}
async function createTask() {{
  const title = document.getElementById('taskTitle').value;
  const prompt = document.getElementById('taskPrompt').value;
  const r = await fetch(BASE + '/tasks/create', {{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify({{title,prompt}})}});
  if (r.ok) {{ location.reload(); }} else {{ showErr(await r.text()); }}
}}
async function runTask(id) {{
  const r = await fetch(BASE + '/tasks/run', {{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify({{id}})}});
  if (r.ok) {{ location.reload(); }} else {{ showErr(await r.text()); }}
}}
async function delTask(id) {{
  const r = await fetch(BASE + '/tasks/delete', {{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify({{id}})}});
  if (r.ok) {{ location.reload(); }} else {{ showErr(await r.text()); }}
}}
</script>
</body>
</html>"#,
        escape_html(&cfg.default_model),
        cfg.authuser,
        tasks.len(),
    )
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(max_chars + 3);
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}
