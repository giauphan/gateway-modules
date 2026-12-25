//! Strongly-typed domain errors and RFC-7807-style HTTP status mapping.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DomainError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("unsupported image format: {0}")]
    UnsupportedMediaType(String),

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("url blocked by SSRF policy: {0}")]
    SsrfBlocked(String),

    #[error("url fetch disabled by module configuration")]
    UrlFetchDisabled,

    #[error("upstream fetch failed: {0}")]
    FetchFailed(String),

    #[error("image decode failed: {0}")]
    ImageDecode(String),

    #[error("ocr engine unavailable: {0}")]
    EngineUnavailable(String),

    #[error("ocr engine failed: {0}")]
    EngineFailed(String),

    #[error("ocr engine timed out after {0} ms")]
    Timeout(u64),

    #[error("too many concurrent OCR jobs; please retry")]
    RateLimited,

    #[error("vision fallback failed: {0}")]
    VisionFailed(String),

    #[error("vision fallback is not configured")]
    VisionNotConfigured,
}

impl DomainError {
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::UnsupportedMediaType(_) => "unsupported_media_type",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::SsrfBlocked(_) => "ssrf_blocked",
            Self::UrlFetchDisabled => "url_fetch_disabled",
            Self::FetchFailed(_) => "fetch_failed",
            Self::ImageDecode(_) => "image_decode_failed",
            Self::EngineUnavailable(_) => "engine_unavailable",
            Self::EngineFailed(_) => "engine_failed",
            Self::Timeout(_) => "timeout",
            Self::RateLimited => "rate_limited",
            Self::VisionFailed(_) => "vision_failed",
            Self::VisionNotConfigured => "vision_not_configured",
        }
    }
}
