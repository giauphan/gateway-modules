//! Pure domain error definitions using `thiserror`.

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("Invalid identifier '{value}': {reason}")]
    InvalidIdentifier { value: String, reason: &'static str },

    #[error("Invalid cron expression '{expression}': {reason}")]
    InvalidCronExpression { expression: String, reason: String },

    #[error("Invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: &'static str },

    #[error("SSRF protection blocked private or loopback address in '{url}'")]
    SsrfBlocked { url: String },

    #[error("Pipeline DAG validation failed: {0}")]
    InvalidDag(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Entity not found: {kind} '{id}'")]
    NotFound { kind: &'static str, id: String },

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Storage failure: {0}")]
    Storage(String),

    #[error("Dispatch failure: {0}")]
    Dispatch(String),
}
