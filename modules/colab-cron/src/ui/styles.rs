//! Embedded Zero-CDN Dashboard CSS Styles.

pub const DASHBOARD_CSS: &str = r#"
:root {
  --bg: #0b0f17;
  --panel: #131a27;
  --panel-alt: #192233;
  --border: #27344d;
  --text: #e6edf7;
  --muted: #8fa3bf;
  --accent: #3b82f6;
  --accent-2: #06b6d4;
  --ok: #10b981;
  --warn: #f59e0b;
  --err: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 20px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
}
.container { max-width: 1360px; margin: 0 auto; }
.header {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
  gap: 12px; margin-bottom: 16px; padding-bottom: 14px; border-bottom: 1px solid var(--border);
}
.title { font-size: 22px; font-weight: 700; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.tabs {
  display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px;
  padding-bottom: 10px; border-bottom: 1px solid var(--border);
}
.tab-btn {
  background: var(--panel); color: var(--muted); border: 1px solid var(--border);
  border-radius: 8px; padding: 7px 14px; font-size: 13px; font-weight: 600; cursor: pointer;
}
.tab-btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
.tab-section.hidden { display: none; }
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px;
  font-weight: 600; text-transform: uppercase; letter-spacing: 0.4px;
}
.b-ok { background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35); }
.b-warn { background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.35); }
.b-err { background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.35); }
.b-info { background: rgba(59,130,246,0.16); color: #60a5fa; border: 1px solid rgba(59,130,246,0.35); }
.b-muted { background: rgba(143,163,191,0.12); color: var(--muted); border: 1px solid var(--border); }
.kpis {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px; margin-bottom: 16px;
}
.kpi {
  background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
  padding: 12px 14px;
}
.kpi-label { font-size: 12px; color: var(--muted); }
.kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(480px, 1fr)); gap: 16px; margin-bottom: 16px; }
.card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
  padding: 16px; margin-bottom: 16px;
}
.card h2 {
  margin: 0 0 12px 0; font-size: 15px; font-weight: 600;
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;
}
.row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }
input, select, textarea {
  background: var(--panel-alt); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 7px 10px; font-size: 13px;
}
textarea { width: 100%; font-family: var(--mono); font-size: 12px; min-height: 110px; }
button {
  background: var(--accent); color: #fff; border: none; border-radius: 6px;
  padding: 7px 12px; font-size: 13px; font-weight: 600; cursor: pointer;
}
button.sec { background: var(--panel-alt); border: 1px solid var(--border); color: var(--text); }
button.tmpl-btn {
  transition: background 0.14s ease, border-color 0.14s ease, box-shadow 0.14s ease, color 0.14s ease;
}
button.tmpl-btn.active {
  background: rgba(59, 130, 246, 0.22);
  border-color: var(--accent);
  color: #fff;
  box-shadow: 0 0 0 1px var(--accent), 0 0 12px rgba(59, 130, 246, 0.25);
}
button.tmpl-btn.active::after {
  content: " \2713";
  color: #60a5fa;
  font-weight: 700;
}
.tmpl-preview {
  display: none;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  background: rgba(59, 130, 246, 0.1);
  border: 1px solid rgba(59, 130, 246, 0.38);
  border-radius: 7px;
  padding: 7px 11px;
  margin-bottom: 10px;
  font-size: 12px;
  color: #dbeafe;
}
.tmpl-preview.visible { display: flex; }
.tmpl-preview code { color: #93c5fd; background: rgba(9, 13, 20, 0.75); }
button.danger { background: #b91c1c; }
button.ok { background: #059669; }
button:hover { opacity: 0.92; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; }
code, pre {
  font-family: var(--mono); background: #090d14; border: 1px solid var(--border);
  border-radius: 6px; font-size: 12px;
}
code { padding: 2px 5px; }
pre { padding: 10px; overflow-x: auto; max-height: 260px; white-space: pre-wrap; word-break: break-word; }
.toast {
  position: fixed; bottom: 18px; right: 18px; background: #1e293b; border: 1px solid var(--accent);
  padding: 10px 14px; border-radius: 8px; font-size: 13px; display: none; z-index: 99;
}
.login-modes {
  display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px;
  background: var(--panel-alt); padding: 4px; border-radius: 8px; border: 1px solid var(--border);
}
.login-mode-btn {
  flex: 1; min-width: 120px; background: transparent; color: var(--muted);
  border: 1px solid transparent; border-radius: 6px; padding: 6px 10px;
  font-size: 12px; font-weight: 600; cursor: pointer;
}
.login-mode-btn.active {
  background: var(--accent); color: #fff; border-color: var(--accent);
}
.login-pane.hidden { display: none; }
.helper-box {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 8px; background: #0d1420; border: 1px solid var(--border); border-radius: 6px;
  padding: 8px 10px; margin-bottom: 10px; font-size: 12px; color: var(--muted);
}
.helper-box code { color: #93c5fd; word-break: break-all; }
.adv-details {
  border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px;
  margin-bottom: 10px; background: rgba(25, 34, 51, 0.45);
}
.adv-details summary {
  cursor: pointer; font-size: 12px; font-weight: 600; color: var(--muted);
  user-select: none;
}
.adv-details[open] summary { margin-bottom: 10px; color: var(--text); }
"#;
