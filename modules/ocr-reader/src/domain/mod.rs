//! Pure Domain Layer for `ocr-reader` (zero framework or transport dependencies).

pub mod config;
pub mod errors;
pub mod extractor;
pub mod types;
pub mod validation;

pub use config::{OcrConfig, PublicOcrConfig};
pub use errors::DomainError;
pub use extractor::{extract_by_mode, ExtractionSummary};
pub use types::{
    BBox, CropRect, EngineChoice, EngineStatus, ImageFormat, ImageSource, OcrBatchEntry,
    OcrBatchItem, OcrBatchRequest, OcrBatchResponse, OcrConfigPatch, OcrLang, OcrLine, OcrMode,
    OcrRequest, OcrResult, OcrWord, PageSegMode, PreprocessPreset, TesseractInfo, VisionStatus,
};
pub use validation::{
    detect_image_format, is_forbidden_ip, sanitize_whitelist, validate_and_parse_url,
    validate_crop, validate_image_bytes, validate_lang, validate_psm, ParsedHttpUrl,
};

pub const MODULE_ID: &str = "ocr-reader";
pub const DEFAULT_MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
pub const DEFAULT_MAX_IMAGE_PIXELS: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;
pub const DEFAULT_MAX_BATCH_SIZE: usize = 10;
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_MIN_CONFIDENCE: f32 = 70.0;
pub const MAX_REDIRECTS: usize = 3;
