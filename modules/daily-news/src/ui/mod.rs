//! Interactive HTML dashboard presenter for Daily News.
//!
//! Clean Architecture Layer: Presentation / Interface Adapters.
//! Renders a zero-CDN responsive web dashboard with live discovery controls,
//! topic/readiness analytics, candidate inspection drawer, and configuration editor.

mod components;
mod scripts;
mod styles;

use crate::domain::{ModuleConfig, NormalizedCandidate, ReadinessStatus};
use components::{render_analytics_strip, render_candidate_rows, render_config_section};
use std::collections::BTreeSet;

/// Context-aware HTML entity escaping for text and attribute contexts.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// URL sanitizer restricting links to safe HTTP and HTTPS schemes without control characters.
/// Defangs dangerous schemes such as `javascript:`, `data:`, and `vbscript:`.
pub fn sanitize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_control) {
        return "#".to_string();
    }
    let bytes = trimmed.as_bytes();
    let is_http = (bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://"))
        || (bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://"));
    if is_http {
        html_escape(trimmed)
    } else {
        "#".to_string()
    }
}

/// Serializes candidates safely for embedding inside `<script type="application/json">`.
fn serialize_candidates_for_script(candidates: &[NormalizedCandidate]) -> String {
    let raw = serde_json::to_string(candidates).unwrap_or_else(|_| "[]".to_string());
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_dashboard_html(
    version: &str,
    engine: &str,
    config: &ModuleConfig,
    consumed_count: usize,
    candidates: &[NormalizedCandidate],
) -> String {
    let safe_version = html_escape(version);
    let safe_engine = html_escape(engine);
    let css = styles::DASHBOARD_CSS;
    let js = scripts::DASHBOARD_JS;

    let video_ready_count = candidates
        .iter()
        .filter(|c| {
            matches!(
                c.research.research_readiness.as_ref().map(|r| r.status),
                Some(ReadinessStatus::VideoReady)
            )
        })
        .count();

    let avg_score = if candidates.is_empty() {
        0.0
    } else {
        let sum: f64 = candidates
            .iter()
            .map(|c| c.scoring.as_ref().map(|s| s.total_score).unwrap_or(0.0))
            .sum();
        sum / candidates.len() as f64
    };

    let mut topic_options = String::from(r#"<option value="all">All Topics</option>"#);
    let unique_topics: BTreeSet<&str> = candidates
        .iter()
        .map(|c| c.topic_family.as_str())
        .filter(|t| !t.is_empty())
        .collect();
    for t in unique_topics {
        let safe_t = html_escape(t);
        topic_options.push_str(&format!(r#"<option value="{safe_t}">{safe_t}</option>"#));
    }

    let analytics_html = render_analytics_strip(candidates);
    let candidate_rows = render_candidate_rows(candidates);
    let config_html = render_config_section(config);
    let safe_default_sources = html_escape(&config.default_sources.join(", "));
    let candidates_json = serialize_candidates_for_script(candidates);

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Daily News &amp; Content Discovery Service</title>
    <style>{css}</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <h1>📰 Daily News &amp; Content Discovery</h1>
      <span class="pill">{safe_engine}</span>
      <span class="pill pill-green">v{safe_version}</span>
    </div>
    <nav class="nav-links" aria-label="Dashboard sections">
      <a class="nav-link" href="#overview">Overview</a>
      <a class="nav-link" href="#discover">Discover</a>
      <a class="nav-link" href="#candidates">Candidates</a>
      <a class="nav-link" href="#config">Config</a>
      <a class="nav-link" href="/custom/daily-news/flow" target="_blank" rel="noopener noreferrer">Flowchart ➔</a>
    </nav>
    <div class="toolbar-actions">
      <button type="button" id="autoRefreshBtn" class="btn btn-secondary btn-sm" onclick="toggleAutoRefresh()">⏱️ Auto: OFF</button>
      <button type="button" class="btn btn-secondary btn-sm" onclick="exportCandidatesJson()">↓ Export JSON</button>
      <button type="button" class="btn btn-sm" onclick="location.reload()">🔄 Refresh</button>
    </div>
  </div>
</header>

<div class="container">
  <section id="overview" class="grid">
    <div class="card">
      <div class="card-label">Runtime Engine</div>
      <div class="card-value" style="font-size:1.25rem;">{safe_engine}</div>
      <div class="card-sub">v{safe_version} · Zero-Python Native</div>
    </div>
    <div class="card">
      <div class="card-label">Consumed Items</div>
      <div class="card-value">{consumed_count}</div>
      <div class="card-sub">Deduplicated published stories</div>
    </div>
    <div class="card">
      <div class="card-label">Freshness Window</div>
      <div class="card-value">{}h</div>
      <div class="card-sub">Max age {}d</div>
    </div>
    <div class="card">
      <div class="card-label">Cached Candidates</div>
      <div class="card-value">{}</div>
      <div class="card-sub">Ranked by 6-axis engine</div>
    </div>
    <div class="card card-green">
      <div class="card-label">Video Ready</div>
      <div class="card-value">{video_ready_count}</div>
      <div class="card-sub">Verified primary + visual evidence</div>
    </div>
    <div class="card card-green">
      <div class="card-label">Average Score</div>
      <div class="card-value">{avg_score:.2}</div>
      <div class="card-sub">6-axis weighted quality</div>
    </div>
  </section>

  {analytics_html}

  <section id="discover" class="panel">
    <div class="panel-head">
      <h3>🔍 Live Discovery &amp; Candidate Filters</h3>
      <span id="visibleCountLabel" class="muted" style="font-size:0.82rem;">{} shown</span>
    </div>
    <div class="row-flex" style="margin-bottom:12px;">
      <input type="text" id="discoverTopics" placeholder="Discover topics (e.g. rust, llm, security)" style="flex:2;min-width:210px;">
      <input type="text" id="discoverSources" value="{safe_default_sources}" placeholder="Sources (hackernews, reddit, github)" style="flex:2;min-width:200px;">
      <input type="number" id="discoverLimit" value="15" min="1" max="50" style="width:90px;" title="Discovery limit">
      <button type="button" class="btn" onclick="runDiscovery(this)">⚡ Run Discovery</button>
    </div>
    <div id="discoverBanner" style="display:none;padding:8px 12px;border-radius:7px;margin-bottom:12px;font-size:0.84rem;background:var(--bg);border:1px solid var(--border);"></div>
    <div class="row-flex">
      <input type="text" id="candSearch" oninput="filterAndSortCandidates()" placeholder="Filter title, publisher, ID..." style="flex:2;min-width:200px;">
      <select id="topicFilter" onchange="filterAndSortCandidates()" style="min-width:160px;">{topic_options}</select>
      <select id="sortSelect" onchange="filterAndSortCandidates()" style="min-width:155px;">
        <option value="score">Sort: Total Score ↓</option>
        <option value="freshness">Sort: Freshness ↓</option>
        <option value="published">Sort: Published ↓</option>
        <option value="publisher">Sort: Publisher A–Z</option>
      </select>
      <button type="button" class="btn btn-secondary btn-sm btn-chip readiness-chip active" onclick="setReadinessFilter('ALL', this)">All</button>
      <button type="button" class="btn btn-secondary btn-sm btn-chip readiness-chip" onclick="setReadinessFilter('VIDEO_READY', this)">Video Ready</button>
      <button type="button" class="btn btn-secondary btn-sm btn-chip readiness-chip" onclick="setReadinessFilter('NEEDS_WORK', this)">Needs Research</button>
    </div>
  </section>

  <section id="candidates">
    <div class="panel-head">
      <h2>Ranked Content Candidates</h2>
      <span class="muted" style="font-size:0.82rem;">Click <strong>Inspect</strong> on any row for 6-axis scores &amp; evidence pipeline actions</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th style="width:42px;">#</th>
            <th>Title &amp; Topic</th>
            <th>Publisher</th>
            <th>Score</th>
            <th>Readiness</th>
            <th>Published (UTC)</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody id="candidatesTbody">{candidate_rows}</tbody>
      </table>
    </div>
  </section>

  {config_html}
</div>

<div id="inspectorBackdrop" class="drawer-backdrop" onclick="if(event.target===this) closeInspector()">
  <aside class="drawer" role="dialog" aria-modal="true" aria-labelledby="inspTitle">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;">
      <div>
        <h3 id="inspTitle" style="margin:0 0 4px;">Candidate Inspector</h3>
        <div id="inspMeta" class="muted" style="font-size:0.8rem;"></div>
      </div>
      <button type="button" class="btn btn-secondary btn-sm" onclick="closeInspector()">✕ Close</button>
    </div>
    <div style="margin-top:8px;word-break:break-all;font-size:0.82rem;">
      <a id="inspUrl" href="#" target="_blank" rel="noopener noreferrer"></a>
    </div>
    <div class="row-flex" style="margin-top:12px;gap:8px;">
      <button type="button" class="btn btn-sm" onclick="runInspectorAction('verify')">✓ Verify Readiness</button>
      <button type="button" class="btn btn-secondary btn-sm" onclick="runInspectorAction('enrich')">📥 Enrich Source</button>
      <button type="button" class="btn btn-secondary btn-sm" onclick="runInspectorAction('discussion')">💬 Discussion</button>
      <button type="button" id="inspLoadSnapBtn" class="btn btn-secondary btn-sm" onclick="runInspectorAction('snapshot')" style="display:none;">📄 Snapshot</button>
      <button type="button" class="btn btn-secondary btn-sm" onclick="copyActiveCandidateId()">📋 Copy ID</button>
      <button type="button" class="btn btn-danger btn-sm" onclick="runInspectorAction('consume')">Mark Consumed</button>
    </div>
    <div class="drawer-section">
      <h4>6-Axis Score Breakdown</h4>
      <div id="inspAxes"></div>
    </div>
    <div class="drawer-section">
      <h4>Research Readiness &amp; Evidence</h4>
      <pre id="inspReadiness" class="snapshot-box"></pre>
    </div>
    <div class="drawer-section">
      <h4>Action Output / Summary</h4>
      <pre id="inspActionOutput" class="snapshot-box"></pre>
    </div>
  </aside>
</div>

<div id="toast" role="status" aria-live="polite"></div>
<script type="application/json" id="candidatesData">{candidates_json}</script>
<script>{js}</script>
</body>
</html>"##,
        config.freshness_window_hours,
        config.max_age_days,
        candidates.len(),
        candidates.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::RawProvenance;

    #[test]
    fn test_render_dashboard() {
        let cfg = ModuleConfig::default();
        let html = render_dashboard_html(env!("CARGO_PKG_VERSION"), "rust-native", &cfg, 5, &[]);
        assert!(html.contains("Daily News"));
        assert!(html.contains("rust-native"));
        assert!(html.contains("Consumed Items"));
        assert!(html.contains("Video Ready"));
        assert!(html.contains("Run Discovery"));
    }

    #[test]
    fn test_dashboard_xss_mitigation() {
        let cfg = ModuleConfig::default();
        let malicious_candidate = NormalizedCandidate {
            candidate_id: "c_xss".to_string(),
            canonical_url: "javascript:alert(document.domain)".to_string(),
            original_url: "javascript:alert(document.domain)".to_string(),
            url: "javascript:alert(document.domain)".to_string(),
            source_url: "javascript:alert(document.domain)".to_string(),
            source_type: "news".to_string(),
            title: r#"Evil <script>alert('xss')</script> & "quotes""#.to_string(),
            publisher: r#"Attacker <img src=x onerror=alert(1)>"#.to_string(),
            normalized_publisher: "attacker".to_string(),
            published_at_utc: r#"2026-11-04" onmouseover="alert(1)"#.to_string(),
            published_at: "2026-11-04".to_string(),
            content_hash: "hash".to_string(),
            title_hash: "thash".to_string(),
            raw_provenance: RawProvenance::default(),
            adapter_version: "1.8.0".to_string(),
            topic_family: "unclassified".to_string(),
            author: None,
            description: None,
            body: None,
            summary: None,
            tags: vec![],
            language: "en".to_string(),
            image_url: None,
            is_evergreen: false,
            content_kind: "news".to_string(),
            updated_at: None,
            discussion_url: Some("javascript:alert('discussion_xss')".to_string()),
            ..Default::default()
        };

        let html = render_dashboard_html(
            env!("CARGO_PKG_VERSION"),
            "rust-native",
            &cfg,
            1,
            &[malicious_candidate],
        );

        // Unescaped HTML tags and javascript hrefs MUST NOT exist in rendered HTML
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("</script>alert"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("href=\"javascript:"));
        assert!(!html.contains("onmouseover=\"alert(1)\""));

        // Must contain sanitized and escaped counterparts
        assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("href=\"#\""));
        assert!(html.contains("2026-11-04&quot; onmouseover=&quot;alert(1)"));
    }
}
