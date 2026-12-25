//! Domain error hierarchy and HTTP/MCP status mappings.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{kind} not found: {id}")]
    NotFound { kind: &'static str, id: String },
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    PayloadTooLarge(String),
    #[error("{0}")]
    RateLimited(String),
    #[error("{0}")]
    InsufficientStorage(String),
    #[error("{message}")]
    Upstream {
        status: u16,
        retryable: bool,
        quota_exceeded: bool,
        auth_expired: bool,
        message: String,
    },
    #[error("{0}")]
    Storage(String),
}

impl DomainError {
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Validation(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound { .. } => 404,
            Self::Conflict(_) => 409,
            Self::PayloadTooLarge(_) => 413,
            Self::RateLimited(_) => 429,
            Self::InsufficientStorage(_) => 507,
            Self::Upstream {
                status,
                quota_exceeded,
                auth_expired,
                ..
            } => {
                if *quota_exceeded {
                    507
                } else if *status == 429 {
                    429
                } else if *auth_expired {
                    401
                } else {
                    502
                }
            }
            Self::Storage(_) => 500,
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "invalid_request",
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::NotFound { .. } => "not_found",
            Self::Conflict(_) => "conflict",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::RateLimited(_) => "rate_limited",
            Self::InsufficientStorage(_) => "insufficient_storage",
            Self::Upstream {
                quota_exceeded,
                auth_expired,
                ..
            } => {
                if *quota_exceeded {
                    "upstream_quota_exceeded"
                } else if *auth_expired {
                    "upstream_auth_expired"
                } else {
                    "upstream_error"
                }
            }
            Self::Storage(_) => "storage_error",
        }
    }

    pub const fn is_retryable_failover(&self) -> bool {
        match self {
            Self::RateLimited(_) | Self::InsufficientStorage(_) => true,
            Self::Upstream {
                retryable,
                quota_exceeded,
                auth_expired,
                ..
            } => *retryable || *quota_exceeded || *auth_expired,
            Self::Validation(_)
            | Self::Unauthorized(_)
            | Self::Forbidden(_)
            | Self::NotFound { .. }
            | Self::Conflict(_)
            | Self::PayloadTooLarge(_)
            | Self::Storage(_) => false,
        }
    }
}
