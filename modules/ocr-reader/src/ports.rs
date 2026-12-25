//! Outbound and inbound port traits (Clean Architecture dependency inversion).

use crate::domain::{
    CropRect, DomainError, ImageFormat, OcrConfig, OcrLine, OcrMode, OcrWord, PreprocessPreset,
    TesseractInfo,
};
use std::sync::Arc;

/// Bundle of runtime-rebuildable outbound adapters created by the composition root factory.
pub struct OcrAdapterBundle {
    pub engine: Arc<dyn OcrEnginePort>,
    pub fetcher: Arc<dyn ImageFetcherPort>,
    pub vision: Arc<dyn VisionFallbackPort>,
}

/// Outbound factory port allowing `OcrService` to rebuild adapters on config update
/// without importing concrete infrastructure types (DIP).
pub trait OcrAdapterFactoryPort: Send + Sync {
    /// Builds runtime adapters from validated configuration.
    fn build(&self, cfg: &OcrConfig) -> OcrAdapterBundle;
}

/// Outbound port for decoding base64 / data-URI image payloads at the boundary.
pub trait ImageCodecPort: Send + Sync {
    /// Decodes a raw base64 string or `data:image/...;base64,...` URI safely.
    ///
    /// # Errors
    /// Returns `DomainError` on malformed input, size overflow, or bad magic bytes.
    fn decode_base64(
        &self,
        raw: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, ImageFormat), DomainError>;
}

#[derive(Debug, Clone)]
pub struct PreprocessedImage {
    pub png_bytes: Vec<u8>,
    pub orig_width: u32,
    pub orig_height: u32,
    pub format: ImageFormat,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct EngineInput<'a> {
    pub png_bytes: &'a [u8],
    pub lang: &'a str,
    pub psm: u8,
    pub whitelist: Option<&'a str>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct EngineOutput {
    pub raw_text: String,
    pub confidence: f32,
    pub lines: Vec<OcrLine>,
    pub words: Vec<OcrWord>,
}

#[derive(Debug, Clone)]
pub struct VisionInput<'a> {
    pub image_bytes: &'a [u8],
    pub mime_type: &'a str,
    pub mode: OcrMode,
    pub lang: &'a str,
    pub whitelist: Option<&'a str>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct PreprocessOptions {
    pub format: ImageFormat,
    pub mode: OcrMode,
    pub preset: PreprocessPreset,
    pub crop: Option<CropRect>,
    pub max_pixels: u64,
    pub multi_pass: bool,
}

pub trait ImagePreprocessorPort: Send + Sync {
    /// Decodes an image buffer and builds 1 or 2 preprocessed PNG variants.
    ///
    /// # Errors
    /// Returns `DomainError` if decoding, pixel bounds, or crop validation fails.
    fn prepare_variants(
        &self,
        raw_bytes: &[u8],
        opts: PreprocessOptions,
    ) -> Result<Vec<PreprocessedImage>, DomainError>;
}

pub trait OcrEnginePort: Send + Sync {
    /// Runs OCR recognition on a prepared PNG buffer.
    ///
    /// # Errors
    /// Returns `DomainError` if engine is missing, rate-limited, times out, or fails.
    fn recognize(&self, input: EngineInput<'_>) -> Result<EngineOutput, DomainError>;

    /// Probes local engine availability, version, and installed languages.
    fn probe(&self) -> TesseractInfo;
}

pub trait ImageFetcherPort: Send + Sync {
    /// Fetches an external image URL with SSRF and byte-size enforcement.
    ///
    /// # Errors
    /// Returns `DomainError` on SSRF rejection, timeout, size overflow, or HTTP failure.
    fn fetch_image(
        &self,
        url: &str,
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Result<(Vec<u8>, ImageFormat), DomainError>;
}

pub trait VisionFallbackPort: Send + Sync {
    /// Returns whether Vision LLM fallback is enabled and minimally configured.
    fn is_configured(&self) -> bool;

    /// Returns the configured model name for diagnostics.
    fn model_name(&self) -> String;

    /// Runs multimodal LLM OCR fallback against the raw image.
    ///
    /// # Errors
    /// Returns `DomainError` if unconfigured, timed out, or upstream responds with an error.
    fn recognize_vision(&self, input: VisionInput<'_>) -> Result<EngineOutput, DomainError>;
}
