//! Runtime configuration model, safe default normalization, and redacted public view.

use super::{
    DEFAULT_MAX_BATCH_SIZE, DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_IMAGE_BYTES,
    DEFAULT_MAX_IMAGE_PIXELS, DEFAULT_MIN_CONFIDENCE, DEFAULT_TIMEOUT_MS,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OcrConfig {
    pub tesseract_bin: String,
    pub default_lang: String,
    pub max_image_bytes: usize,
    pub max_image_pixels: u64,
    pub max_concurrency: usize,
    pub max_batch_size: usize,
    pub timeout_ms: u64,
    pub allow_url_fetch: bool,
    pub default_min_confidence: f32,
    pub http_host: String,
    pub http_port: u16,
    pub vision_enabled: bool,
    pub vision_api_url: String,
    pub vision_api_key: String,
    pub vision_model: String,
}

impl Default for OcrConfig {
    fn default() -> Self {
        Self {
            tesseract_bin: "tesseract".to_string(),
            default_lang: "eng".to_string(),
            max_image_bytes: DEFAULT_MAX_IMAGE_BYTES,
            max_image_pixels: DEFAULT_MAX_IMAGE_PIXELS,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            allow_url_fetch: true,
            default_min_confidence: DEFAULT_MIN_CONFIDENCE,
            http_host: "127.0.0.1".to_string(),
            http_port: 0,
            vision_enabled: false,
            vision_api_url: String::new(),
            vision_api_key: String::new(),
            vision_model: String::new(),
        }
    }
}

impl OcrConfig {
    /// Repairs blank or zeroed fields written by partial UI/config saves back to safe defaults.
    pub fn normalize_defaults(&mut self) {
        if self.tesseract_bin.trim().is_empty() {
            self.tesseract_bin = "tesseract".to_string();
        }
        if self.default_lang.trim().is_empty() {
            self.default_lang = "eng".to_string();
        }
        if self.http_host.trim().is_empty() {
            self.http_host = "127.0.0.1".to_string();
        }
        if self.max_image_bytes < 1024 {
            self.max_image_bytes = DEFAULT_MAX_IMAGE_BYTES;
        }
        if self.max_image_pixels < 1024 {
            self.max_image_pixels = DEFAULT_MAX_IMAGE_PIXELS;
        }
        if self.max_concurrency == 0 {
            self.max_concurrency = DEFAULT_MAX_CONCURRENCY;
        }
        if self.max_batch_size == 0 {
            self.max_batch_size = DEFAULT_MAX_BATCH_SIZE;
        }
        if self.timeout_ms < 500 {
            self.timeout_ms = DEFAULT_TIMEOUT_MS;
        }
    }

    #[must_use]
    pub fn to_public(&self) -> PublicOcrConfig {
        PublicOcrConfig {
            tesseract_bin: self.tesseract_bin.clone(),
            default_lang: self.default_lang.clone(),
            max_image_bytes: self.max_image_bytes,
            max_image_pixels: self.max_image_pixels,
            max_concurrency: self.max_concurrency,
            max_batch_size: self.max_batch_size,
            timeout_ms: self.timeout_ms,
            allow_url_fetch: self.allow_url_fetch,
            default_min_confidence: self.default_min_confidence,
            http_host: self.http_host.clone(),
            http_port: self.http_port,
            vision_enabled: self.vision_enabled,
            vision_api_url: self.vision_api_url.clone(),
            vision_api_key_set: !self.vision_api_key.trim().is_empty(),
            vision_model: self.vision_model.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicOcrConfig {
    pub tesseract_bin: String,
    pub default_lang: String,
    pub max_image_bytes: usize,
    pub max_image_pixels: u64,
    pub max_concurrency: usize,
    pub max_batch_size: usize,
    pub timeout_ms: u64,
    pub allow_url_fetch: bool,
    pub default_min_confidence: f32,
    pub http_host: String,
    pub http_port: u16,
    pub vision_enabled: bool,
    pub vision_api_url: String,
    pub vision_api_key_set: bool,
    pub vision_model: String,
}
