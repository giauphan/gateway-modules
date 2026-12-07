//! Embedded CSS styles for the Daily News interactive dashboard.
//!
//! Clean Architecture Layer: Presentation / Interface Adapters.

pub const DASHBOARD_CSS: &str = r#"
:root {
  --bg: #0b1120;
  --surface: #111827;
  --surface-2: #1e293b;
  --border: #2b3649;
  --primary: #38bdf8;
  --primary-hover: #0ea5e9;
  --text: #f8fafc;
  --muted: #94a3b8;
  --accent: #22c55e;
  --warn: #f59e0b;
  --err: #ef4444;
  --purple: #a78bfa;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 0 20px 56px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.container { max-width: 1260px; margin: 0 auto; }
a { color: var(--primary); text-decoration: none; }
a:hover { text-decoration: underline; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  background: var(--bg);
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 0.82em;
  color: var(--primary);
}
.muted { color: var(--muted); }

/* Sticky Topbar */
.topbar {
  position: sticky;
  top: 0;
  z-index: 40;
  background: rgba(11, 17, 32, 0.92);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--border);
  margin: 0 -20px 24px;
  padding: 12px 20px;
}
.topbar-inner {
  max-width: 1260px;
  margin: 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}
.brand { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.brand h1 { margin: 0; font-size: 1.2rem; display: flex; align-items: center; gap: 8px; }
.pill {
  font-size: 0.72rem;
  font-weight: 700;
  padding: 2px 9px;
  border-radius: 999px;
  border: 1px solid rgba(56, 189, 248, 0.35);
  background: rgba(56, 189, 248, 0.12);
  color: var(--primary);
  text-transform: uppercase;
  letter-spacing: 0.03em;
}
.pill-green {
  border-color: rgba(34, 197, 94, 0.35);
  background: rgba(34, 197, 94, 0.12);
  color: var(--accent);
}
.nav-links { display: flex; gap: 6px; flex-wrap: wrap; }
.nav-link {
  color: var(--muted);
  font-size: 0.84rem;
  font-weight: 500;
  padding: 6px 10px;
  border-radius: 6px;
  border: 1px solid transparent;
}
.nav-link:hover { color: var(--text); background: var(--surface-2); border-color: var(--border); text-decoration: none; }
.toolbar-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

/* Cards & Grids */
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
  gap: 14px;
  margin-bottom: 20px;
}
.charts-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: 16px;
  margin-bottom: 22px;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
}
.card-label {
  font-size: 0.74rem;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.05em;
  font-weight: 600;
}
.card-value {
  font-size: 1.65rem;
  font-weight: 700;
  margin-top: 6px;
  color: var(--primary);
}
.card-sub { font-size: 0.78rem; color: var(--muted); margin-top: 4px; }
.card-green .card-value { color: var(--accent); }

/* Bars & Badges */
.chart-title {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 12px;
  font-size: 0.92rem;
  font-weight: 600;
}
.bar-list { display: flex; flex-direction: column; gap: 10px; }
.bar-head { display: flex; justify-content: space-between; font-size: 0.8rem; margin-bottom: 4px; }
.bar-track {
  width: 100%;
  height: 8px;
  background: var(--surface-2);
  border-radius: 999px;
  overflow: hidden;
}
.bar-fill { height: 100%; border-radius: 999px; transition: width 0.25s ease; }

.badge {
  display: inline-block;
  font-size: 0.7rem;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 999px;
  white-space: nowrap;
}
.badge-ready { background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.35); }
.badge-warn { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }
.badge-muted { background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }
.badge-err { background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.35); }
.tag {
  display: inline-block;
  background: var(--surface-2);
  border: 1px solid var(--border);
  padding: 2px 7px;
  border-radius: 5px;
  font-size: 0.74rem;
  color: var(--text);
}

/* Forms & Buttons */
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px;
  margin-bottom: 20px;
}
.panel-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
  gap: 10px;
  flex-wrap: wrap;
}
.panel-head h2, .panel-head h3 { margin: 0; font-size: 1.05rem; }
.row-flex { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
input[type=text], input[type=number], select, textarea {
  background: var(--bg);
  border: 1px solid var(--border);
  color: var(--text);
  padding: 8px 10px;
  border-radius: 7px;
  font-size: 0.86rem;
  font-family: inherit;
}
input:focus, select:focus, textarea:focus {
  outline: 2px solid rgba(56, 189, 248, 0.4);
  border-color: var(--primary);
}
.btn {
  background: #0284c7;
  color: #fff;
  border: 1px solid rgba(255, 255, 255, 0.1);
  padding: 7px 14px;
  border-radius: 7px;
  cursor: pointer;
  font-weight: 600;
  font-size: 0.84rem;
  transition: background 0.15s ease;
}
.btn:hover { background: var(--primary-hover); }
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
.btn-secondary { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }
.btn-secondary:hover { background: #293548; }
.btn-sm { padding: 4px 10px; font-size: 0.76rem; }
.btn-chip.active { background: var(--primary); color: #0b1120; border-color: var(--primary); }
.btn-danger { background: transparent; color: #f87171; border: 1px solid rgba(239, 68, 68, 0.5); }
.btn-danger:hover { background: rgba(239, 68, 68, 0.15); }

/* Table */
.table-wrap {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow-x: auto;
  margin-bottom: 22px;
}
table { width: 100%; border-collapse: collapse; }
th, td { padding: 11px 13px; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.86rem; }
th {
  background: #162032;
  font-size: 0.74rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
tbody tr:hover { background: rgba(56, 189, 248, 0.04); }
.score-val { font-weight: 700; color: var(--accent); font-variant-numeric: tabular-nums; }
.mini-bar { width: 72px; height: 5px; background: var(--surface-2); border-radius: 999px; overflow: hidden; margin-top: 4px; }
.mini-fill { height: 100%; background: linear-gradient(90deg, #0ea5e9, #22c55e); }

/* Candidate Inspector Modal / Drawer */
.drawer-backdrop {
  display: none;
  position: fixed;
  inset: 0;
  background: rgba(2, 6, 23, 0.72);
  z-index: 60;
  justify-content: flex-end;
}
.drawer-backdrop.open { display: flex; }
.drawer {
  width: min(580px, 100vw);
  height: 100vh;
  overflow-y: auto;
  background: var(--surface);
  border-left: 1px solid var(--border);
  padding: 22px;
  box-shadow: -12px 0 36px rgba(0, 0, 0, 0.5);
}
.drawer-section {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 13px;
  margin-top: 14px;
}
.drawer-section h4 { margin: 0 0 8px; font-size: 0.84rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.04em; }
pre.snapshot-box {
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 0.78rem;
  max-height: 220px;
  overflow-y: auto;
  margin: 0;
  color: #cbd5e1;
}

/* Config Form Grid */
.cfg-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
  gap: 12px;
}
.field label { display: block; font-size: 0.78rem; color: var(--muted); font-weight: 600; margin-bottom: 5px; }
.field input, .field select { width: 100%; }

/* Toast */
#toast {
  position: fixed;
  right: 20px;
  bottom: 20px;
  z-index: 80;
  min-width: 240px;
  max-width: 420px;
  padding: 10px 14px;
  border-radius: 8px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text);
  font-size: 0.85rem;
  box-shadow: 0 10px 28px rgba(0, 0, 0, 0.45);
  display: none;
}
#toast.show { display: block; }
#toast.ok { border-color: var(--accent); }
#toast.err { border-color: var(--err); color: #fca5a5; }
"#;
