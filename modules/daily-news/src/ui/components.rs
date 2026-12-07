//! HTML section renderers for the Daily News interactive dashboard.
//!
//! Clean Architecture Layer: Presentation / Interface Adapters.

use super::{html_escape, sanitize_url};
use crate::domain::{ModuleConfig, NormalizedCandidate, ReadinessStatus};
use std::collections::BTreeMap;

pub(super) fn readiness_label_and_class(cand: &NormalizedCandidate) -> (&'static str, &'static str) {
    match cand.research.research_readiness.as_ref().map(|r| r.status) {
        Some(ReadinessStatus::VideoReady) => ("VIDEO_READY", "badge-ready"),
        Some(ReadinessStatus::MockVerified) => ("MOCK_VERIFIED", "badge-warn"),
        Some(ReadinessStatus::NeedsVerification) => ("NEEDS_VERIFICATION", "badge-warn"),
        Some(ReadinessStatus::NeedsVisualEvidence) => ("NEEDS_VISUAL", "badge-warn"),
        Some(ReadinessStatus::NeedsResearch) => ("NEEDS_RESEARCH", "badge-warn"),
        Some(ReadinessStatus::NeedsRevalidation) => ("NEEDS_REVALIDATION", "badge-warn"),
        Some(ReadinessStatus::NeedsSource) => ("NEEDS_SOURCE", "badge-muted"),
        Some(ReadinessStatus::Rejected) => ("REJECTED", "badge-err"),
        Some(ReadinessStatus::Discovered) | None => ("DISCOVERED", "badge-muted"),
    }
}

pub(super) fn render_analytics_strip(candidates: &[NormalizedCandidate]) -> String {
    let mut topic_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut readiness_counts: BTreeMap<&str, usize> = BTreeMap::new();

    for c in candidates {
        let topic = if c.topic_family.is_empty() {
            "unclassified"
        } else {
            c.topic_family.as_str()
        };
        *topic_counts.entry(topic).or_insert(0) += 1;
        let (r_label, _) = readiness_label_and_class(c);
        *readiness_counts.entry(r_label).or_insert(0) += 1;
    }

    let total = candidates.len().max(1);
    let mut topic_vec: Vec<(&str, usize)> = topic_counts.into_iter().collect();
    topic_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let topic_bars = if topic_vec.is_empty() {
        "<div class='muted' style='font-size:0.84rem;'>No cached candidates to chart yet. Run discovery below.</div>".to_string()
    } else {
        let mut out = String::with_capacity(topic_vec.len() * 140);
        for (topic, cnt) in topic_vec.iter().take(6) {
            let pct = (*cnt as f64 / total as f64) * 100.0;
            let safe_topic = html_escape(topic);
            out.push_str(&format!(
                r#"<div>
  <div class="bar-head"><span>{safe_topic}</span><strong>{cnt} ({pct:.0}%)</strong></div>
  <div class="bar-track"><div class="bar-fill" style="width:{pct:.1}%;background:linear-gradient(90deg,#0ea5e9,#38bdf8);"></div></div>
</div>"#
            ));
        }
        out
    };

    let mut readiness_vec: Vec<(&str, usize)> = readiness_counts.into_iter().collect();
    readiness_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let readiness_bars = if readiness_vec.is_empty() {
        "<div class='muted' style='font-size:0.84rem;'>Readiness pipeline states appear once candidates are discovered.</div>".to_string()
    } else {
        let mut out = String::with_capacity(readiness_vec.len() * 140);
        for (state, cnt) in &readiness_vec {
            let pct = (*cnt as f64 / total as f64) * 100.0;
            let color = match *state {
                "VIDEO_READY" => "#22c55e",
                "REJECTED" => "#ef4444",
                "NEEDS_SOURCE" | "DISCOVERED" => "#64748b",
                _ => "#f59e0b",
            };
            out.push_str(&format!(
                r#"<div>
  <div class="bar-head"><span>{state}</span><strong>{cnt} ({pct:.0}%)</strong></div>
  <div class="bar-track"><div class="bar-fill" style="width:{pct:.1}%;background:{color};"></div></div>
</div>"#
            ));
        }
        out
    };

    format!(
        r#"<section class="charts-grid">
  <div class="card">
    <div class="chart-title"><span>📊 Topic Family Distribution</span><span class="muted">{} total</span></div>
    <div class="bar-list">{topic_bars}</div>
  </div>
  <div class="card">
    <div class="chart-title"><span>🎬 Video Production Readiness</span><span class="muted">Evidence Gate</span></div>
    <div class="bar-list">{readiness_bars}</div>
  </div>
</section>"#,
        candidates.len()
    )
}

pub(super) fn render_candidate_rows(candidates: &[NormalizedCandidate]) -> String {
    if candidates.is_empty() {
        return r#"<tr><td colspan="7" style="text-align:center;padding:2rem;" class="muted">No candidates currently cached. Use <strong>Run Discovery</strong> above to refresh live feeds.</td></tr>"#.to_string();
    }

    let mut candidate_rows = String::with_capacity(candidates.len() * 480);
    for (i, c) in candidates.iter().enumerate() {
        let score = c.scoring.as_ref().map(|s| s.total_score).unwrap_or(0.0);
        let freshness = c.scoring.as_ref().map(|s| s.axes.freshness).unwrap_or(0.0);
        let score_pct = (score * 100.0).clamp(0.0, 100.0);
        let safe_id = html_escape(&c.candidate_id);
        let safe_url = sanitize_url(&c.canonical_url);
        let safe_title = html_escape(&c.title);
        let safe_publisher = html_escape(&c.publisher);
        let safe_topic = html_escape(&c.topic_family);
        let safe_pub_time = html_escape(&c.published_at_utc);
        let (r_label, r_cls) = readiness_label_and_class(c);

        let disc_link = match &c.discussion_url {
            Some(d) if d != &c.canonical_url => {
                let safe_disc_url = sanitize_url(d);
                format!(
                    r#"<a href="{safe_disc_url}" target="_blank" rel="noopener noreferrer" class="tag" style="margin-left:6px;font-size:0.7rem;">Discussion</a>"#
                )
            }
            _ => String::new(),
        };

        candidate_rows.push_str(&format!(
            r#"<tr data-cand-row="1" data-cid="{safe_id}" data-topic="{safe_topic}" data-readiness="{r_label}" data-score="{score:.4}" data-freshness="{freshness:.4}" data-published="{safe_pub_time}" data-publisher="{safe_publisher}">
                <td class="muted">{}</td>
                <td>
                    <div><strong><a href="{safe_url}" target="_blank" rel="noopener noreferrer">{safe_title}</a></strong>{disc_link}</div>
                    <div style="margin-top:4px;display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                        <span class="tag">{safe_topic}</span>
                        <code style="font-size:0.72rem;">{safe_id}</code>
                    </div>
                </td>
                <td><span class="tag">{safe_publisher}</span></td>
                <td>
                    <span class="score-val">{score:.2}</span>
                    <div class="mini-bar"><div class="mini-fill" style="width:{score_pct:.0}%;"></div></div>
                </td>
                <td><span class="badge {r_cls}">{r_label}</span></td>
                <td class="muted" style="font-size:0.8rem;white-space:nowrap;">{safe_pub_time}</td>
                <td style="white-space:nowrap;">
                    <button type="button" class="btn btn-secondary btn-sm" data-cid="{safe_id}" onclick="openInspector(this.dataset.cid)">Inspect</button>
                </td>
            </tr>"#,
            i + 1
        ));
    }
    candidate_rows
}

pub(super) fn render_config_section(config: &ModuleConfig) -> String {
    let safe_newsnow = html_escape(&config.newsnow_url);
    let safe_sources = html_escape(&config.default_sources.join(", "));
    let safe_subreddits = html_escape(&config.reddit_subreddits.join(", "));
    let safe_redis_url = html_escape(&config.redis_url);
    let safe_redis_key = html_escape(&config.redis_key);
    let req_latest_chk = if config.require_latest_news {
        "checked"
    } else {
        ""
    };
    let reddit_chk = if config.reddit_enabled {
        "checked"
    } else {
        ""
    };
    let redis_chk = if config.redis_enabled { "checked" } else { "" };
    let stream_sel = if config.redis_type != "list" {
        "selected"
    } else {
        ""
    };
    let list_sel = if config.redis_type == "list" {
        "selected"
    } else {
        ""
    };

    format!(
        r##"<section id="config" class="panel">
  <div class="panel-head">
    <h3>⚙️ Ingestion &amp; Discovery Configuration</h3>
    <button type="button" class="btn btn-sm" onclick="saveConfig(this)">Save Configuration</button>
  </div>
  <div class="cfg-grid">
    <div class="field">
      <label for="cfgNewsNowUrl">NewsNow Base URL</label>
      <input type="text" id="cfgNewsNowUrl" value="{safe_newsnow}">
    </div>
    <div class="field">
      <label for="cfgFreshness">Freshness Window (Hours)</label>
      <input type="number" id="cfgFreshness" min="1" max="8760" step="1" value="{}">
    </div>
    <div class="field">
      <label for="cfgMaxAge">Max Age (Days)</label>
      <input type="number" id="cfgMaxAge" min="1" max="365" value="{}">
    </div>
    <div class="field">
      <label for="cfgDefaultSources">Default Sources (comma-separated)</label>
      <input type="text" id="cfgDefaultSources" value="{safe_sources}">
    </div>
    <div class="field">
      <label for="cfgSubreddits">Reddit Subreddits</label>
      <input type="text" id="cfgSubreddits" value="{safe_subreddits}">
    </div>
    <div class="field">
      <label for="cfgRedisUrl">Redis URL</label>
      <input type="text" id="cfgRedisUrl" value="{safe_redis_url}">
    </div>
    <div class="field">
      <label for="cfgRedisKey">Redis Key</label>
      <input type="text" id="cfgRedisKey" value="{safe_redis_key}">
    </div>
    <div class="field">
      <label for="cfgRedisType">Redis Structure</label>
      <select id="cfgRedisType">
        <option value="stream" {stream_sel}>stream (XREVRANGE)</option>
        <option value="list" {list_sel}>list (LRANGE)</option>
      </select>
    </div>
  </div>
  <div class="row-flex" style="margin-top:12px;gap:16px;">
    <label class="muted" style="font-size:0.84rem;display:flex;align-items:center;gap:6px;cursor:pointer;">
      <input type="checkbox" id="cfgRequireLatest" {req_latest_chk}> Require Latest News
    </label>
    <label class="muted" style="font-size:0.84rem;display:flex;align-items:center;gap:6px;cursor:pointer;">
      <input type="checkbox" id="cfgRedditEnabled" {reddit_chk}> Enable Native Reddit Feed
    </label>
    <label class="muted" style="font-size:0.84rem;display:flex;align-items:center;gap:6px;cursor:pointer;">
      <input type="checkbox" id="cfgRedisEnabled" {redis_chk}> Enable Redis Provider
    </label>
  </div>
</section>"##,
        config.freshness_window_hours, config.max_age_days
    )
}
