//! Pure Domain Layer: Entities, Value Objects, Validation, and Deterministic Rules.
//!
//! Zero framework, HTTP, or SQLite dependencies.

use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::fmt;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MODULE_ID: &str = "gemini-web-module";
pub const TABLE_TASK: &str = "task";
pub const PHYSICAL_TABLE_TASK: &str = "mod_gemini_web_module__task";
pub const DEFAULT_BASE_URL: &str = "https://gemini.google.com";
pub const DEFAULT_PROCESS_SESSION_URL: &str =
    "https://geminiweb-pa.clients6.google.com/v1/processSession";
pub const DEFAULT_MODEL: &str = "gemini-4-carbon";
pub const DEFAULT_BUILD_LABEL: &str = "boq_gemini-web-uiserver_20261209.12_p0";

/// Strongly-typed domain error for validation, persistence, and upstream failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainError {
    Validation(String),
    NotFound(String),
    Storage(String),
    Upstream(String),
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) => write!(f, "Validation error: {msg}"),
            Self::NotFound(msg) => write!(f, "Not found: {msg}"),
            Self::Storage(msg) => write!(f, "Storage error: {msg}"),
            Self::Upstream(msg) => write!(f, "Upstream error: {msg}"),
        }
    }
}

impl std::error::Error for DomainError {}

/// Validated non-empty task identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskId(String);

impl TaskId {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(DomainError::Validation(
                "Task ID must be 1..=128 characters".to_string(),
            ));
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(DomainError::Validation(
                "Task ID may only contain ASCII alphanumeric characters, '-' or '_'".to_string(),
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Lifecycle status of a row in the `task` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "cancelled" | "canceled" => Ok(Self::Cancelled),
            other => Err(DomainError::Validation(format!(
                "Invalid task status '{other}': expected pending, running, completed, failed, or cancelled"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Domain entity persisted in `mod_gemini_web_module__task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiTask {
    pub id: String,
    pub title: String,
    pub prompt: String,
    pub model: String,
    pub status: TaskStatus,
    pub conversation_id: Option<String>,
    pub response_id: Option<String>,
    pub result_text: Option<String>,
    pub error_message: Option<String>,
    pub authuser: i64,
    pub metadata_json: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Input payload for creating a new task.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateTaskInput {
    pub title: Option<String>,
    pub prompt: String,
    pub model: Option<String>,
    pub conversation_id: Option<String>,
    pub authuser: Option<i64>,
    pub metadata_json: Option<String>,
}

/// Input payload for updating an existing task.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateTaskInput {
    pub status: Option<String>,
    pub title: Option<String>,
    pub conversation_id: Option<String>,
    pub response_id: Option<String>,
    pub result_text: Option<String>,
    pub error_message: Option<String>,
    pub metadata_json: Option<String>,
}

/// Runtime configuration for Gemini Web session & upstream requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiConfig {
    #[serde(default = "default_authuser")]
    pub authuser: i64,
    #[serde(default = "default_model_str")]
    pub default_model: String,
    #[serde(default = "default_base_url_str")]
    pub base_url: String,
    #[serde(default = "default_process_session_url_str")]
    pub process_session_url: String,
    #[serde(default = "default_build_label_str")]
    pub build_label: String,
    #[serde(default)]
    pub at_token: String,
    #[serde(default)]
    pub cookie: String,
    #[serde(default)]
    pub sapisid: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

const fn default_authuser() -> i64 {
    2
}

fn default_model_str() -> String {
    DEFAULT_MODEL.to_string()
}

fn default_base_url_str() -> String {
    DEFAULT_BASE_URL.to_string()
}

fn default_process_session_url_str() -> String {
    DEFAULT_PROCESS_SESSION_URL.to_string()
}

fn default_build_label_str() -> String {
    DEFAULT_BUILD_LABEL.to_string()
}

const fn default_timeout_secs() -> u64 {
    30
}

impl Default for GeminiConfig {
    fn default() -> Self {
        Self {
            authuser: default_authuser(),
            default_model: default_model_str(),
            base_url: default_base_url_str(),
            process_session_url: default_process_session_url_str(),
            build_label: default_build_label_str(),
            at_token: String::new(),
            cookie: String::new(),
            sapisid: String::new(),
            api_key: String::new(),
            timeout_secs: default_timeout_secs(),
        }
    }
}

/// Summary of a Gemini Web conversation from `MaZiqc` or HAR ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationSummary {
    pub conversation_id: String,
    pub title: String,
    pub snippet: Option<String>,
    pub updated_at: Option<String>,
}

/// A single prompt/response turn in a Gemini Web conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationTurn {
    pub conversation_id: String,
    pub response_id: Option<String>,
    pub candidate_id: Option<String>,
    pub prompt: String,
    pub response_text: String,
    pub title: Option<String>,
    pub model: Option<String>,
}

/// Result returned by executing a prompt against Gemini Web.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatReply {
    pub text: String,
    pub model: String,
    pub conversation_id: Option<String>,
    pub response_id: Option<String>,
    pub candidate_id: Option<String>,
}

/// Result of parsing a `.har` capture file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarImportSummary {
    pub entries_total: usize,
    pub batchexecute_count: usize,
    pub process_session_count: usize,
    pub authuser: Option<i64>,
    pub at_token_present: bool,
    pub api_key_present: bool,
    pub cookie_present: bool,
    pub build_label: Option<String>,
    pub models_detected: Vec<String>,
    pub rpcids_seen: Vec<String>,
    pub captured_turns: Vec<ConversationTurn>,
    pub seeded_task_ids: Vec<String>,
}

/// Returns current UNIX epoch seconds as a deterministic string timestamp.
pub fn now_iso_or_epoch() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    secs.to_string()
}

/// Derives a concise task title from the prompt when no explicit title is supplied.
pub fn derive_title_from_prompt(prompt: &str) -> String {
    let first_line = prompt.lines().next().unwrap_or("").trim();
    let mut out = String::with_capacity(64);
    for (idx, ch) in first_line.chars().enumerate() {
        if idx >= 60 {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "Untitled Gemini Task".to_string()
    } else {
        out
    }
}

/// Computes Google's `SAPISIDHASH <ts>_<sha1(ts + " " + sapisid + " " + origin)>_u` value.
pub fn compute_sapisidhash(sapisid: &str, origin: &str, timestamp_secs: u64) -> Option<String> {
    let sid = sapisid.trim();
    let orig = origin.trim().trim_end_matches('/');
    if sid.is_empty() || orig.is_empty() {
        return None;
    }
    let mut hasher = Sha1::new();
    hasher.update(format!("{timestamp_secs} {sid} {orig}").as_bytes());
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(40);
    for b in digest {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    Some(format!("SAPISIDHASH {timestamp_secs}_{hex}_u"))
}

/// Extracts `SAPISID` from a raw `Cookie:` header string if present.
pub fn extract_sapisid_from_cookie(cookie: &str) -> Option<String> {
    for part in cookie.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("SAPISID=") {
            let v = val.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// SSRF validation: requires `https://` and blocks loopback, link-local, and RFC1918 hosts.
pub fn validate_upstream_url(raw_url: &str) -> Result<String, DomainError> {
    let trimmed = raw_url.trim();
    let rest = trimmed.strip_prefix("https://").ok_or_else(|| {
        DomainError::Validation(format!(
            "Upstream URL must start with https://: '{trimmed}'"
        ))
    })?;
    let host_port = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    let host = host_port
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_matches(['[', ']']);

    if host.is_empty() {
        return Err(DomainError::Validation(
            "Upstream URL has an empty host".to_string(),
        ));
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
        return Err(DomainError::Validation(format!(
            "Blocked private/local upstream host: '{host}'"
        )));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
        };
        if blocked {
            return Err(DomainError::Validation(format!(
                "Blocked non-public IP upstream host: '{host}'"
            )));
        }
    }
    Ok(trimmed.to_string())
}
