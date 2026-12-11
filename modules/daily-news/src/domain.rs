//! Domain models, value objects, and sanitization for Daily News.
//!
//! Pure domain logic matching Clean Architecture rules and strict contracts.

mod candidate_merge;
mod config;
pub mod handoff_reservation;
mod html_text;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub use crate::date::*;
pub use crate::research_readiness::*;
pub use crate::scoring::ProductionReadinessScoring;
pub use crate::url::*;
pub use candidate_merge::*;
pub use config::*;
pub use html_text::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringAxes {
    pub freshness: f64,
    pub publisher_authority: f64,
    pub fact_density: f64,
    pub visual_potential: f64,
    pub audience_interest: f64,
    pub feasibility: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateScoring {
    pub total_score: f64,
    pub axes: ScoringAxes,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoryboardEvidence {
    #[serde(default)]
    pub hook: Option<String>,
    #[serde(default)]
    pub viewer_question: Option<String>,
    #[serde(default)]
    pub symptom: Option<String>,
    #[serde(default)]
    pub root_cause: Option<String>,
    #[serde(default)]
    pub remedy: Option<String>,
    #[serde(default)]
    pub evidence_excerpt: Option<String>,
    #[serde(default)]
    pub source_snapshot: Option<String>,
    #[serde(default)]
    pub snapshot_sha256: Option<String>,
}

impl StoryboardEvidence {
    pub fn from_json_map(obj: &serde_json::Map<String, serde_json::Value>) -> Self {
        let get_str = |k: &str| obj.get(k).and_then(|v| v.as_str()).map(str::to_string);
        Self {
            hook: get_str("hook"),
            viewer_question: get_str("viewer_question"),
            symptom: get_str("symptom"),
            root_cause: get_str("root_cause"),
            remedy: get_str("remedy"),
            evidence_excerpt: get_str("evidence_excerpt"),
            source_snapshot: get_str("source_snapshot"),
            snapshot_sha256: get_str("snapshot_sha256"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawProvenance {
    pub source_id: String,
    pub source_feed: String,
    #[serde(default)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl Default for RawProvenance {
    fn default() -> Self {
        Self {
            source_id: String::new(),
            source_feed: "daily-news".to_string(),
            extra: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawNewsItem {
    pub id: String,
    pub url: String,
    pub title: String,
    pub published_at: String,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub discussion_url: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub is_evergreen: bool,
    #[serde(default)]
    pub content_kind: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(flatten)]
    pub evidence: StoryboardEvidence,
    #[serde(default)]
    pub extra: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub content_origin: ContentOrigin,
    #[serde(default)]
    pub published_at_kind: PublishedAtKind,
    #[serde(flatten)]
    pub research: ResearchEvidenceFields,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ResearchEvidenceFields {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub article_author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discussion: Option<DiscussionPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_source: Option<PrimarySourceEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<ClaimEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub visual_evidence: Vec<VisualEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub research_readiness: Option<ResearchReadiness>,
}

impl std::ops::Deref for RawNewsItem {
    type Target = ResearchEvidenceFields;
    fn deref(&self) -> &Self::Target {
        &self.research
    }
}

impl std::ops::DerefMut for RawNewsItem {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.research
    }
}

impl RawNewsItem {
    pub fn new(
        id: impl Into<String>,
        url: impl Into<String>,
        title: impl Into<String>,
        published_at: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            url: url.into(),
            title: title.into(),
            published_at: published_at.into(),
            publisher: None,
            author: None,
            description: None,
            body: None,
            discussion_url: None,
            tags: Vec::new(),
            is_evergreen: false,
            content_kind: None,
            updated_at: None,
            evidence: StoryboardEvidence::default(),
            extra: HashMap::new(),
            content_origin: ContentOrigin::Unknown,
            published_at_kind: PublishedAtKind::Unknown,
            research: ResearchEvidenceFields::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NormalizedCandidate {
    pub candidate_id: String,
    pub canonical_url: String,
    pub original_url: String,
    pub url: String,
    pub source_url: String,
    pub source_type: String,
    pub title: String,
    pub publisher: String,
    pub normalized_publisher: String,
    pub published_at_utc: String,
    pub published_at: String,
    pub content_hash: String,
    pub title_hash: String,
    pub raw_provenance: RawProvenance,
    pub adapter_version: String,
    pub topic_family: String,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(default)]
    pub is_evergreen: bool,
    #[serde(default = "default_content_kind")]
    pub content_kind: String,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub discussion_url: Option<String>,
    #[serde(flatten)]
    pub evidence: StoryboardEvidence,
    #[serde(default)]
    pub independent_fact_check: Option<serde_json::Value>,
    #[serde(default)]
    pub scoring: Option<CandidateScoring>,
    #[serde(default)]
    pub content_origin: ContentOrigin,
    #[serde(default = "default_published_at_kind")]
    pub published_at_kind: String,
    #[serde(flatten)]
    pub research: ResearchEvidenceFields,
}

impl std::ops::Deref for NormalizedCandidate {
    type Target = ResearchEvidenceFields;
    fn deref(&self) -> &Self::Target {
        &self.research
    }
}

impl std::ops::DerefMut for NormalizedCandidate {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.research
    }
}

fn default_published_at_kind() -> String {
    "unknown".to_string()
}

fn default_language() -> String {
    "en".to_string()
}
fn default_content_kind() -> String {
    "news".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub tier: String,
    pub status: String,
    pub count: usize,
    pub candidates: Vec<NormalizedCandidate>,
    #[serde(default)]
    pub source_file: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub diagnostics: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiscussionComment {
    pub id: String,
    pub author: Option<String>,
    pub body: String,
    pub score: i64,
    pub created_utc: u64,
    pub created_at: String,
    pub permalink: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replies: Vec<DiscussionComment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiscussionThread {
    pub id: String,
    pub subreddit: Option<String>,
    pub title: Option<String>,
    pub author: Option<String>,
    pub permalink: String,
    pub url: Option<String>,
    pub selftext: Option<String>,
    pub score: i64,
    pub num_comments: i64,
    pub comments: Vec<DiscussionComment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReservationStatus {
    Reserved,
    Published,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HandoffReservation {
    pub reservation_id: String,
    pub candidate_id: String,
    pub token_hash: String,
    pub worker_id: String,
    pub created_at: String,
    pub expires_at: u64,
    pub status: ReservationStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProductionHandoff {
    pub candidate: NormalizedCandidate,
    pub reservation_token: String,
    pub lease_seconds: u64,
    pub expires_at: u64,
}

impl std::ops::Deref for ProductionHandoff {
    type Target = NormalizedCandidate;
    fn deref(&self) -> &Self::Target {
        &self.candidate
    }
}

/// Structured record of an idempotency key registration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdempotencyRecord {
    pub candidate_id: String,
    pub action: String,
}
