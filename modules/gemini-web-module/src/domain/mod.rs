//! Pure Domain Layer: Entities, Value Objects, and Deterministic Lifecycle Rules.
//!
//! Zero framework, HTTP, or SQLite dependencies.

mod validation;

pub use validation::{
    compute_sapisidhash, compute_turn_fingerprint, derive_title_from_prompt,
    extract_candidate_id_from_metadata, extract_https_origin, extract_sapisid_from_cookie,
    extract_thread_mode_from_metadata, mask_proxy_url, mask_secret_preview,
    merge_candidate_id_into_metadata, merge_thread_mode_into_metadata, normalize_opt_str,
    now_iso_or_epoch, summarize_cookie_preview, truncate_chars, validate_base_origin,
    validate_header_safe, validate_metadata_json, validate_optional_proxy_url,
    validate_upstream_url,
};

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

pub const MODULE_ID: &str = "gemini-web-module";
pub const MOUNT_PREFIX: &str = "/custom/gemini-web";
pub const GATEWAY_MOUNT_PREFIX: &str = "/modules/gemini-web-module";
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

/// Controls whether a prompt starts a new Gemini thread, strictly continues an existing
/// `conversation_id`, or automatically falls back to a new thread if the old thread was deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreadMode {
    /// Continue `conversation_id` if provided, and automatically fall back to a new thread
    /// if the old thread was deleted or rejected upstream.
    #[default]
    Auto,
    /// Always start a brand-new Gemini thread (ignores any `conversation_id`).
    New,
    /// Strictly continue the provided `conversation_id` (fails if missing or deleted).
    Continue,
}

impl ThreadMode {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "new" | "fresh" => Ok(Self::New),
            "continue" | "old" | "existing" => Ok(Self::Continue),
            other => Err(DomainError::Validation(format!(
                "Invalid thread_mode '{other}': expected auto, new, or continue"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::New => "new",
            Self::Continue => "continue",
        }
    }
}

/// Multi-turn conversation continuation tuple (`[conversation_id, response_id, candidate_id]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationContext {
    pub conversation_id: String,
    pub response_id: Option<String>,
    pub candidate_id: Option<String>,
}

impl ConversationContext {
    pub fn new(
        conversation_id: &str,
        response_id: Option<&str>,
        candidate_id: Option<&str>,
    ) -> Option<Self> {
        let cid = normalize_opt_str(Some(conversation_id))?;
        Some(Self {
            conversation_id: cid,
            response_id: normalize_opt_str(response_id),
            candidate_id: normalize_opt_str(candidate_id),
        })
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

impl GeminiTask {
    /// Constructs a validated `Pending` task entity from creation input and defaults.
    pub fn from_create_input(
        input: &CreateTaskInput,
        default_model: &str,
        default_authuser: i64,
    ) -> Result<Self, DomainError> {
        let prompt = input.prompt.trim();
        if prompt.is_empty() {
            return Err(DomainError::Validation(
                "Prompt cannot be empty".to_string(),
            ));
        }
        let fallback_model = if default_model.trim().is_empty() {
            DEFAULT_MODEL
        } else {
            default_model.trim()
        };
        let metadata_json = validate_metadata_json(input.metadata_json.as_deref())?;
        let now = now_iso_or_epoch();
        Ok(Self {
            id: format!("task_{}", Uuid::new_v4().simple()),
            title: normalize_opt_str(input.title.as_deref())
                .unwrap_or_else(|| derive_title_from_prompt(prompt)),
            prompt: prompt.to_string(),
            model: normalize_opt_str(input.model.as_deref())
                .unwrap_or_else(|| fallback_model.to_string()),
            status: TaskStatus::Pending,
            conversation_id: normalize_opt_str(input.conversation_id.as_deref()),
            response_id: None,
            result_text: None,
            error_message: None,
            authuser: input.authuser.unwrap_or(default_authuser),
            metadata_json,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// Applies an `UpdateTaskInput` patch cleanly, clearing `result_text`/`error_message` when empty.
    pub fn apply_patch(&mut self, patch: &UpdateTaskInput) -> Result<(), DomainError> {
        if let Some(ref st) = patch.status {
            self.status = TaskStatus::parse(st)?;
        }
        if let Some(title) = normalize_opt_str(patch.title.as_deref()) {
            self.title = title;
        }
        if let Some(ref raw_prompt) = patch.prompt {
            let trimmed = raw_prompt.trim();
            if trimmed.is_empty() {
                return Err(DomainError::Validation(
                    "Prompt cannot be empty".to_string(),
                ));
            }
            self.prompt = trimmed.to_string();
        }
        if let Some(model) = normalize_opt_str(patch.model.as_deref()) {
            self.model = model;
        }
        if let Some(au) = patch.authuser {
            self.authuser = au;
        }
        if let Some(ref cid) = patch.conversation_id {
            self.conversation_id = normalize_opt_str(Some(cid.as_str()));
        }
        if let Some(ref rid) = patch.response_id {
            self.response_id = normalize_opt_str(Some(rid.as_str()));
        }
        if let Some(ref res) = patch.result_text {
            self.result_text = (!res.is_empty()).then(|| res.clone());
        }
        if let Some(ref err) = patch.error_message {
            self.error_message = (!err.is_empty()).then(|| err.clone());
        }
        if let Some(ref meta) = patch.metadata_json {
            self.metadata_json = validate_metadata_json(Some(meta.as_str()))?;
        }
        self.updated_at = now_iso_or_epoch();
        Ok(())
    }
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
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub authuser: Option<i64>,
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub response_id: Option<String>,
    #[serde(default)]
    pub result_text: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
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
    #[serde(default)]
    pub proxy_url: String,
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
            proxy_url: String::new(),
        }
    }
}

impl GeminiConfig {
    /// Validates upstream URLs against SSRF/domain allowlist and ensures header tokens contain no CRLF bytes.
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_base_origin(&self.base_url)?;
        validate_upstream_url(&self.process_session_url)?;
        validate_header_safe("cookie", &self.cookie)?;
        validate_header_safe("api_key", &self.api_key)?;
        validate_header_safe("at_token", &self.at_token)?;
        validate_header_safe("build_label", &self.build_label)?;
        validate_header_safe("sapisid", &self.sapisid)?;
        validate_optional_proxy_url(&self.proxy_url)?;
        Ok(())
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

/// Result of 1-step session bootstrap (Cookie / Copy-as-cURL / Netscape cookies.txt + live `/app` check).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBootstrapResult {
    pub ok: bool,
    pub authenticated: bool,
    pub email: Option<String>,
    pub authuser: i64,
    pub cookie_configured: bool,
    pub at_token_configured: bool,
    pub api_key_configured: bool,
    pub build_label: String,
    pub source: String,
    pub message: String,
}
