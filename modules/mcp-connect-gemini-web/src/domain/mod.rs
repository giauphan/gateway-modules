//! Domain Layer: Pure entities, newtypes, validation rules, and facade re-exports.

mod config;
mod security;

pub use crate::mcp_schemas::{tools_schema, SERVER_INSTRUCTIONS};
pub use config::BridgeConfig;
pub use security::{
    is_mcp_request_authorized, is_protected_cleanup_extension, is_protected_path_segment,
    mask_secret_preview, negotiate_protocol_version, redact_mcp_path, truncate_text,
};

use thiserror::Error;

pub const MODULE_ID: &str = "mcp-connect-gemini-web";
pub const SERVICE_NAME: &str = "agy-vps-bridge";
pub const MOUNT_PREFIX: &str = "/custom/mcp-connect-gemini-web";
pub const GATEWAY_MOUNT_PREFIX: &str = "/api/modules/mcp-connect-gemini-web";

pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 8788;
pub const DEFAULT_MAX_OUTPUT_CHARS: usize = 24_000;
pub const DEFAULT_TIMEOUT_SEC: u64 = 240;
pub const MIN_TIMEOUT_SEC: u64 = 15;
pub const DEFAULT_MAX_TIMEOUT_SEC: u64 = 600;
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TOP_DIRS: usize = 30;

pub const DEFAULT_CLOUDFLARED_BIN: &str = "cloudflared";

#[derive(Debug, Error)]
pub enum DomainError {
    #[error("Invalid parameter: {0}")]
    InvalidParam(String),
    #[error("Unknown tool: {0}")]
    UnknownTool(String),
    #[error("Execution error: {0}")]
    Execution(String),
}

/// Validated slug for `conversation_id` and `model` (`^[A-Za-z0-9._:-]{1,80}$`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSlug(String);

impl SafeSlug {
    /// Parses and validates a slug string.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidParam`] if empty, longer than 80 ASCII chars,
    /// or contains characters outside `[A-Za-z0-9._:-]`.
    pub fn parse(raw: &str, field_name: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        let len = trimmed.len();
        if len == 0
            || len > 80
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(DomainError::InvalidParam(format!(
                "Invalid {field_name} format"
            )));
        }
        Ok(Self(trimmed.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated reasoning effort level accepted by `agy --effort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningEffort {
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl ReasoningEffort {
    /// Parses a case-insensitive effort level.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidParam`] if the value is not a recognized effort.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "xhigh" => Ok(Self::XHigh),
            "max" => Ok(Self::Max),
            other => Err(DomainError::InvalidParam(format!(
                "Invalid effort '{other}'"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
            Self::Max => "max",
        }
    }
}

/// Structured command execution result returned by [`crate::ports::CommandRunner`].
#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}
