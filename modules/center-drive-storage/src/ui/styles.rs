//! Perceptual Dual-Theme (Dark Obsidian & Light Alabaster) Bento CSS tokens and layout rules.

pub const CONSOLE_CSS: &str = r#"
:root, [data-theme="dark"] {
  --bg-canvas: #09090B;
  --bg-rail: #111115;
  --bg-surface: #15151A;
  --bg-elevated: #1C1C23;
  --ink-primary: #F4F4F6;
  --ink-muted: #9496A1;
  --hairline: rgba(255, 255, 255, 0.07);
  --specular: inset 0 1px 0 rgba(255, 255, 255, 0.07);
  --accent: #3B82F6;
  --btn-primary-bg: #2563EB;
  --accent-ink: #60A5FA;
  --ok: #10B981;
  --warn: #F59E0B;
  --danger: #EF4444;
  --shadow-card: 0 12px 28px rgba(0, 0, 0, 0.36);
}
[data-theme="light"] {
  --bg-canvas: #F6F5F1;
  --bg-rail: #EFECE5;
  --bg-surface: #FFFFFF;
  --bg-elevated: #F3F1EC;
  --ink-primary: #18181B;
  --ink-muted: #52525B;
  --hairline: rgba(24, 24, 27, 0.08);
  --specular: inset 0 1px 0 rgba(255, 255, 255, 0.8);
  --accent: #1D4ED8;
  --btn-primary-bg: #1D4ED8;
  --accent-ink: #1E40AF;
  --ok: #047857;
  --warn: #B45309;
  --danger: #B91C1C;
  --shadow-card: 0 8px 22px rgba(24, 24, 27, 0.06);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg-canvas);
  color: var(--ink-primary);
  font-family: "Plus Jakarta Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  font-size: 13.5px;
  line-height: 1.45;
  font-variant-numeric: tabular-nums;
}
code, pre, .num, .pill-num, .hero-metric {
  font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  font-variant-numeric: tabular-nums;
}
.shell { display: grid; grid-template-columns: 236px 1fr; min-height: 100vh; }
.rail {
  background: var(--bg-rail);
  border-right: 1px solid var(--hairline);
  padding: 18px 12px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
}
.brand { display: flex; align-items: center; gap: 10px; padding: 4px 8px 18px; }
.brand-title { font-weight: 700; font-size: 15px; letter-spacing: -0.02em; }
.brand-sub { font-size: 11.5px; color: var(--ink-muted); }
.ic { width: 16px; height: 16px; flex-shrink: 0; }
.ic-lg { width: 24px; height: 24px; color: var(--accent-ink); }
.nav { display: flex; flex-direction: column; gap: 4px; flex: 1; }
.nav-btn {
  display: flex; align-items: center; gap: 10px; width: 100%; min-height: 38px;
  padding: 8px 10px; border: 1px solid transparent; border-radius: 10px;
  background: transparent; color: var(--ink-muted); cursor: pointer; text-align: left;
  font-size: 13px; font-weight: 500; transition: background-color 160ms cubic-bezier(0.22,1,0.36,1), color 160ms;
}
.nav-btn:hover { background: var(--bg-elevated); color: var(--ink-primary); }
.nav-btn.active {
  background: var(--bg-surface); color: var(--ink-primary);
  border-color: var(--hairline); box-shadow: var(--specular);
}
.pill-num { margin-left: auto; font-size: 11px; padding: 2px 7px; border-radius: 999px; background: var(--bg-elevated); }
.rail-foot { border-top: 1px solid var(--hairline); padding: 12px 8px 0; font-size: 12px; color: var(--ink-muted); }
.status-line { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
.dot { width: 6px; height: 6px; border-radius: 50%; display: inline-block; }
.dot-ok { background: var(--ok); box-shadow: 0 0 8px var(--ok); }
.dot-warn { background: var(--warn); box-shadow: 0 0 8px var(--warn); }
.dot-err { background: var(--danger); }
.doc-link { color: var(--accent-ink); text-decoration: none; font-weight: 500; }
.canvas { padding: 18px 24px 36px; max-width: 1320px; width: 100%; margin: 0 auto; }
.topbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 18px; flex-wrap: wrap; }
.search-wrap {
  display: flex; align-items: center; gap: 8px; background: var(--bg-surface);
  border: 1px solid var(--hairline); border-radius: 10px; padding: 0 12px; flex: 1; min-width: 240px; max-width: 440px;
}
.search-wrap input { border: 0; background: transparent; color: var(--ink-primary); width: 100%; height: 36px; outline: none; }
.top-actions, .row-gap { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.bento-grid { display: grid; grid-template-columns: 7fr 5fr; gap: 16px; margin-bottom: 16px; }
.card {
  background: var(--bg-surface); border: 1px solid var(--hairline);
  border-radius: 12px; padding: 18px; box-shadow: var(--specular), var(--shadow-card); margin-bottom: 16px;
}
.hero-card {
  border-radius: 18px;
  background: radial-gradient(120% 120% at 0% 0%, rgba(59,130,246,0.12), transparent 55%), var(--bg-surface);
}
.alert-strip {
  border-radius: 12px; padding: 12px 16px; margin-bottom: 16px;
  background: rgba(245, 158, 11, 0.10); border: 1px solid rgba(245, 158, 11, 0.32);
  display: flex; flex-direction: column; gap: 8px;
}
.alert-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 12.5px; }
.eyebrow { font-size: 11.5px; font-weight: 600; letter-spacing: 0.06em; color: var(--ink-muted); }
.hero-metric { font-size: 38px; font-weight: 700; letter-spacing: -0.03em; margin: 6px 0 4px; }
.hero-sub, .muted-note { font-size: 12.5px; color: var(--ink-muted); }
.meter-track { height: 8px; border-radius: 999px; background: var(--bg-elevated); overflow: hidden; margin: 14px 0; }
.meter-fill { height: 100%; background: linear-gradient(90deg, var(--accent), var(--ok)); transition: width 200ms cubic-bezier(0.22,1,0.36,1); }
.hero-kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; padding-top: 8px; border-top: 1px solid var(--hairline); }
.k-lbl { display: block; font-size: 11px; color: var(--ink-muted); }
.card-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.card-head h2 { margin: 0; font-size: 15px; font-weight: 600; letter-spacing: -0.01em; }
.form-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; align-items: end; }
.fld-lbl { display: block; font-size: 11.5px; font-weight: 500; color: var(--ink-muted); margin-bottom: 4px; }
input, select {
  width: 100%; min-height: 36px; padding: 6px 10px; border-radius: 8px;
  border: 1px solid var(--hairline); background: var(--bg-elevated); color: var(--ink-primary); font-size: 13px;
}
input:focus-visible, select:focus-visible, button:focus-visible, a:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.token-mini { width: 175px; }
.btn {
  min-height: 36px; padding: 0 13px; border-radius: 8px; border: 1px solid var(--hairline);
  font-size: 13px; font-weight: 600; cursor: pointer; transition: transform 120ms, background-color 160ms;
}
.btn:active { transform: translateY(0.5px); }
.btn-primary { background: var(--btn-primary-bg); color: #FFFFFF; border-color: transparent; }
.btn-ghost { background: var(--bg-elevated); color: var(--ink-primary); }
.btn-warn { background: rgba(245,158,11,0.16); color: var(--warn); border-color: rgba(245,158,11,0.35); }
.btn-danger { background: rgba(239,68,68,0.16); color: var(--danger); border-color: rgba(239,68,68,0.35); }
.btn-sm { min-height: 30px; padding: 0 10px; font-size: 12px; }
.btn-align { display: flex; gap: 8px; align-items: center; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 10px 8px; border-bottom: 1px solid var(--hairline); text-align: left; font-size: 12.5px; }
th { font-size: 11.5px; font-weight: 600; color: var(--ink-muted); }
th.num, td.num { text-align: right; }
.ledger-list { display: flex; flex-direction: column; gap: 8px; max-height: 210px; overflow-y: auto; }
.ledger-row { display: flex; justify-content: space-between; align-items: center; padding: 7px 0; border-bottom: 1px solid var(--hairline); font-size: 12.5px; }
.pills-strip { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; }
.vf-pill { padding: 4px 10px; border-radius: 999px; border: 1px solid var(--hairline); background: var(--bg-elevated); font-size: 12px; cursor: pointer; }
.vf-pill.active { border-color: var(--accent); color: var(--accent-ink); }
.secret-blur { filter: blur(4.5px); transition: filter 180ms cubic-bezier(0.22,1,0.36,1); }
.secret-blur.revealed, .secret-blur:focus { filter: none; }
.vault-row { display: flex; gap: 8px; align-items: center; }
.modal-backdrop { position: fixed; inset: 0; background: rgba(9,9,11,0.72); display: flex; align-items: center; justify-content: center; padding: 16px; z-index: 40; }
.modal-card { background: var(--bg-surface); border: 1px solid var(--hairline); border-radius: 18px; padding: 20px; max-width: 580px; width: 100%; box-shadow: var(--shadow-card); }
.seg-bar { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; background: var(--bg-elevated); padding: 4px; border-radius: 10px; margin-bottom: 12px; }
.seg-btn { min-height: 34px; border: 0; border-radius: 7px; background: transparent; color: var(--ink-muted); font-weight: 600; cursor: pointer; }
.seg-btn.active { background: var(--bg-surface); color: var(--ink-primary); box-shadow: var(--specular); }
.outcome-box, .code-out { margin-top: 12px; padding: 12px; border-radius: 8px; background: var(--bg-elevated); border: 1px solid var(--hairline); font-size: 12.5px; overflow-x: auto; }
.toast { position: fixed; right: 20px; bottom: 20px; background: var(--bg-surface); border: 1px solid var(--hairline); padding: 10px 14px; border-radius: 10px; box-shadow: var(--shadow-card); z-index: 60; font-weight: 500; }
.chk-lbl { display: flex; align-items: center; gap: 6px; font-size: 12.5px; cursor: pointer; }
.chk-lbl input { width: auto; min-height: auto; }
.hidden { display: none !important; }
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; }
}
@media (max-width: 860px) {
  .shell { grid-template-columns: 1fr; }
  .bento-grid, .form-grid { grid-template-columns: 1fr; }
  .hero-kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
"#;
