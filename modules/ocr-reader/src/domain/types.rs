//! Core domain types, modes, request/response contracts, and runtime config.

use super::{validate_lang, validate_psm, DomainError};
use serde::{Deserialize, Serialize};

/// Validated Tesseract language pack selector (e.g. `eng`, `eng+vie`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OcrLang(String);

impl OcrLang {
    /// Parses and validates a language specification.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidRequest` on empty, overlong, or disallowed characters.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        Ok(Self(validate_lang(raw)?))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated Tesseract page segmentation mode (`0..=13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PageSegMode(u8);

impl PageSegMode {
    /// Parses and validates a page segmentation mode.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidRequest` when outside `0..=13`.
    pub fn parse(raw: u8) -> Result<Self, DomainError> {
        Ok(Self(validate_psm(raw)?))
    }

    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

/// Typed partial configuration patch passed from interface adapters into `OcrService`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OcrConfigPatch {
    pub tesseract_bin: Option<String>,
    pub default_lang: Option<String>,
    pub max_image_bytes: Option<u64>,
    pub max_image_pixels: Option<u64>,
    pub max_concurrency: Option<u64>,
    pub max_batch_size: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub allow_url_fetch: Option<bool>,
    pub default_min_confidence: Option<f64>,
    pub http_host: Option<String>,
    pub http_port: Option<u64>,
    pub vision_enabled: Option<bool>,
    pub vision_api_url: Option<String>,
    pub vision_api_key: Option<String>,
    pub vision_model: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OcrMode {
    #[default]
    Auto,
    Number,
    Alphanumeric,
    Code,
    Text,
    Structured,
}

impl OcrMode {
    #[must_use]
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "number" | "digits" | "digit" | "numeric" | "int" => Self::Number,
            "alphanumeric" | "alnum" => Self::Alphanumeric,
            "code" | "otp" | "captcha" | "token" => Self::Code,
            "text" | "plain" | "doc" | "document" => Self::Text,
            "structured" | "layout" | "boxes" | "bbox" => Self::Structured,
            _ => Self::Auto,
        }
    }

    #[must_use]
    pub const fn default_psm(self) -> u8 {
        match self {
            Self::Number | Self::Alphanumeric | Self::Code => 7,
            Self::Auto | Self::Text | Self::Structured => 3,
        }
    }

    #[must_use]
    pub const fn default_whitelist(self, allow_decimal: bool) -> Option<&'static str> {
        match self {
            Self::Number if allow_decimal => Some("0123456789.,-+"),
            Self::Number => Some("0123456789"),
            Self::Alphanumeric | Self::Code => {
                Some("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
            }
            Self::Auto | Self::Text | Self::Structured => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Number => "number",
            Self::Alphanumeric => "alphanumeric",
            Self::Code => "code",
            Self::Text => "text",
            Self::Structured => "structured",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EngineChoice {
    #[default]
    Auto,
    Tesseract,
    Vision,
}

impl EngineChoice {
    #[must_use]
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tesseract" | "tess" | "local" => Self::Tesseract,
            "vision" | "llm" | "vlm" => Self::Vision,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PreprocessPreset {
    #[default]
    Auto,
    None,
    Document,
    Captcha,
    Digits,
    Invert,
}

impl PreprocessPreset {
    #[must_use]
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "raw" | "off" => Self::None,
            "document" | "doc" | "text" => Self::Document,
            "captcha" | "code" => Self::Captcha,
            "digits" | "number" | "numeric" => Self::Digits,
            "invert" | "dark" => Self::Invert,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    Png,
    Jpeg,
    Gif,
    Webp,
    Bmp,
    Tiff,
}

impl ImageFormat {
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
            Self::Bmp => "image/bmp",
            Self::Tiff => "image/tiff",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CropRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BBox {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcrWord {
    pub text: String,
    pub confidence: f32,
    pub bbox: BBox,
    pub line_num: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcrLine {
    pub text: String,
    pub confidence: f32,
    pub bbox: BBox,
}

#[derive(Debug, Clone)]
pub enum ImageSource {
    Bytes {
        data: Vec<u8>,
        hint_mime: Option<String>,
    },
    Base64(String),
    Url(String),
}

#[derive(Debug, Clone)]
pub struct OcrRequest {
    pub source: ImageSource,
    pub mode: OcrMode,
    pub engine: EngineChoice,
    pub lang: Option<String>,
    pub psm: Option<u8>,
    pub whitelist: Option<String>,
    pub allow_decimal: bool,
    pub preprocess: PreprocessPreset,
    pub crop: Option<CropRect>,
    pub min_confidence: Option<f32>,
    pub include_words: bool,
    pub multi_pass: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcrResult {
    pub ok: bool,
    pub mode: String,
    pub engine_used: String,
    pub text: String,
    pub raw_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub numbers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub candidates: Vec<String>,
    pub confidence: f32,
    pub lang: String,
    pub width: u32,
    pub height: u32,
    pub format: String,
    pub preprocess_applied: String,
    pub fallback_triggered: bool,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<OcrLine>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<OcrWord>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OcrBatchRequest {
    pub items: Vec<OcrBatchItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OcrBatchItem {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub image_base64: Option<String>,
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub psm: Option<u8>,
    #[serde(default)]
    pub whitelist: Option<String>,
    #[serde(default)]
    pub allow_decimal: Option<bool>,
    #[serde(default)]
    pub preprocess: Option<String>,
    #[serde(default)]
    pub crop: Option<CropRect>,
    #[serde(default)]
    pub min_confidence: Option<f32>,
    #[serde(default)]
    pub include_words: Option<bool>,
    #[serde(default)]
    pub multi_pass: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OcrBatchEntry {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<OcrResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OcrBatchResponse {
    pub ok: bool,
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub results: Vec<OcrBatchEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TesseractInfo {
    pub available: bool,
    pub version: Option<String>,
    pub languages: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VisionStatus {
    pub enabled: bool,
    pub configured: bool,
    pub model: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub tesseract: TesseractInfo,
    pub vision: VisionStatus,
    pub modes: &'static [&'static str],
    pub presets: &'static [&'static str],
    pub supported_formats: &'static [&'static str],
}
