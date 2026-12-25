//! Application Orchestrator (`OcrService`) — depends ONLY on `domain` and `ports`.

mod batch;
mod config;
mod selection;

use crate::domain::{
    validate_image_bytes, DomainError, EngineChoice, EngineStatus, ImageFormat, ImageSource,
    OcrBatchRequest, OcrBatchResponse, OcrConfig, OcrConfigPatch, OcrRequest, OcrResult,
    PublicOcrConfig, VisionStatus,
};
use crate::ports::{
    ImageCodecPort, ImageFetcherPort, ImagePreprocessorPort, OcrAdapterFactoryPort, OcrEnginePort,
    PreprocessOptions, VisionFallbackPort, VisionInput,
};
use std::sync::{Arc, RwLock};
use std::time::Instant;

const MODES: &[&str] = &[
    "auto",
    "number",
    "alphanumeric",
    "code",
    "text",
    "structured",
];
const PRESETS: &[&str] = &["auto", "none", "document", "captcha", "digits", "invert"];
const FORMATS: &[&str] = &["png", "jpeg", "gif", "webp", "bmp", "tiff"];

pub struct OcrService {
    config: RwLock<OcrConfig>,
    preprocessor: Arc<dyn ImagePreprocessorPort>,
    codec: Arc<dyn ImageCodecPort>,
    engine: RwLock<Arc<dyn OcrEnginePort>>,
    fetcher: RwLock<Arc<dyn ImageFetcherPort>>,
    vision: RwLock<Arc<dyn VisionFallbackPort>>,
    adapter_factory: Option<Arc<dyn OcrAdapterFactoryPort>>,
}

impl OcrService {
    /// Builds an `OcrService` using injected ports and an adapter factory for hot config reloads.
    #[must_use]
    pub fn new(
        config: OcrConfig,
        preprocessor: Arc<dyn ImagePreprocessorPort>,
        codec: Arc<dyn ImageCodecPort>,
        adapter_factory: Arc<dyn OcrAdapterFactoryPort>,
    ) -> Self {
        let bundle = adapter_factory.build(&config);
        Self {
            config: RwLock::new(config),
            preprocessor,
            codec,
            engine: RwLock::new(bundle.engine),
            fetcher: RwLock::new(bundle.fetcher),
            vision: RwLock::new(bundle.vision),
            adapter_factory: Some(adapter_factory),
        }
    }

    /// Builds an `OcrService` with fixed injected port adapters (for unit/integration tests).
    #[must_use]
    pub fn with_ports(
        config: OcrConfig,
        preprocessor: Arc<dyn ImagePreprocessorPort>,
        codec: Arc<dyn ImageCodecPort>,
        engine: Arc<dyn OcrEnginePort>,
        fetcher: Arc<dyn ImageFetcherPort>,
        vision: Arc<dyn VisionFallbackPort>,
    ) -> Self {
        Self {
            config: RwLock::new(config),
            preprocessor,
            codec,
            engine: RwLock::new(engine),
            fetcher: RwLock::new(fetcher),
            vision: RwLock::new(vision),
            adapter_factory: None,
        }
    }

    #[must_use]
    pub fn config_snapshot(&self) -> OcrConfig {
        match self.config.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    #[must_use]
    pub fn public_config(&self) -> PublicOcrConfig {
        self.config_snapshot().to_public()
    }

    /// Updates runtime configuration using a typed DTO patch and rebuilds adapters if a factory is set.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidRequest` when numeric or language bounds are invalid.
    pub fn update_config(&self, patch: &OcrConfigPatch) -> Result<PublicOcrConfig, DomainError> {
        config::update_config(self, patch)
    }

    #[must_use]
    pub fn status(&self) -> EngineStatus {
        let cfg = self.config_snapshot();
        let engine = self.engine_handle();
        let vision = self.vision_handle();
        EngineStatus {
            tesseract: engine.probe(),
            vision: VisionStatus {
                enabled: cfg.vision_enabled,
                configured: vision.is_configured(),
                model: vision.model_name(),
            },
            modes: MODES,
            presets: PRESETS,
            supported_formats: FORMATS,
        }
    }

    /// Runs the full OCR pipeline on a single request.
    ///
    /// # Errors
    /// Returns `DomainError` on validation, fetch, decode, engine, or timeout failures.
    pub fn recognize(&self, req: &OcrRequest) -> Result<OcrResult, DomainError> {
        let start = Instant::now();
        let cfg = self.config_snapshot();
        let params = selection::resolve_request_params(req, &cfg)?;
        let (raw_bytes, format) = self.resolve_source(&req.source, &cfg)?;

        let effective_multi_pass = req.multi_pass && req.engine != EngineChoice::Vision;
        let variants = self.preprocessor.prepare_variants(
            &raw_bytes,
            PreprocessOptions {
                format,
                mode: req.mode,
                preset: req.preprocess,
                crop: req.crop,
                max_pixels: cfg.max_image_pixels,
                multi_pass: effective_multi_pass,
            },
        )?;
        let first = variants
            .first()
            .ok_or_else(|| DomainError::ImageDecode("preprocessor returned no variants".into()))?;
        let (orig_width, orig_height) = (first.orig_width, first.orig_height);

        let engine = self.engine_handle();
        let vision = self.vision_handle();

        if req.engine == EngineChoice::Vision {
            let out = vision.recognize_vision(VisionInput {
                image_bytes: &raw_bytes,
                mime_type: format.mime_type(),
                mode: req.mode,
                lang: params.lang.as_str(),
                whitelist: params.whitelist.as_deref(),
                timeout_ms: cfg.timeout_ms,
            })?;
            return Ok(selection::build_result(
                req,
                "vision",
                &out,
                params.lang.as_str(),
                orig_width,
                orig_height,
                format,
                "raw",
                false,
                start,
            ));
        }

        let (mut chosen, best_label) = selection::run_tesseract_variants(
            &*engine,
            &variants,
            req.mode,
            params.lang.as_str(),
            params.psm.value(),
            params.whitelist.as_deref(),
            cfg.timeout_ms,
        )?;
        let mut engine_used = "tesseract";
        let mut fallback_triggered = false;

        if req.engine == EngineChoice::Auto
            && vision.is_configured()
            && (chosen.raw_text.trim().is_empty() || chosen.confidence < params.min_confidence)
        {
            if let Ok(vision_out) = vision.recognize_vision(VisionInput {
                image_bytes: &raw_bytes,
                mime_type: format.mime_type(),
                mode: req.mode,
                lang: params.lang.as_str(),
                whitelist: params.whitelist.as_deref(),
                timeout_ms: cfg.timeout_ms,
            }) {
                if !vision_out.raw_text.trim().is_empty() {
                    chosen = vision_out;
                    engine_used = "vision";
                    fallback_triggered = true;
                }
            }
        }

        Ok(selection::build_result(
            req,
            engine_used,
            &chosen,
            params.lang.as_str(),
            orig_width,
            orig_height,
            format,
            &best_label,
            fallback_triggered,
            start,
        ))
    }

    /// Runs OCR across a bounded batch of items without aborting on per-item failures.
    ///
    /// # Errors
    /// Returns `DomainError` if the batch envelope itself violates bounds.
    pub fn recognize_batch(
        &self,
        batch: &OcrBatchRequest,
    ) -> Result<OcrBatchResponse, DomainError> {
        batch::recognize_batch(self, batch)
    }

    pub(crate) fn engine_handle(&self) -> Arc<dyn OcrEnginePort> {
        match self.engine.read() {
            Ok(g) => Arc::clone(&g),
            Err(p) => Arc::clone(&p.into_inner()),
        }
    }

    pub(crate) fn fetcher_handle(&self) -> Arc<dyn ImageFetcherPort> {
        match self.fetcher.read() {
            Ok(g) => Arc::clone(&g),
            Err(p) => Arc::clone(&p.into_inner()),
        }
    }

    pub(crate) fn vision_handle(&self) -> Arc<dyn VisionFallbackPort> {
        match self.vision.read() {
            Ok(g) => Arc::clone(&g),
            Err(p) => Arc::clone(&p.into_inner()),
        }
    }

    fn resolve_source(
        &self,
        source: &ImageSource,
        cfg: &OcrConfig,
    ) -> Result<(Vec<u8>, ImageFormat), DomainError> {
        match source {
            ImageSource::Bytes { data, .. } => {
                let format = validate_image_bytes(data, cfg.max_image_bytes)?;
                Ok((data.clone(), format))
            }
            ImageSource::Base64(b64) => self.codec.decode_base64(b64, cfg.max_image_bytes),
            ImageSource::Url(url) => {
                if !cfg.allow_url_fetch {
                    return Err(DomainError::UrlFetchDisabled);
                }
                let fetcher = self.fetcher_handle();
                fetcher.fetch_image(url, cfg.max_image_bytes, cfg.timeout_ms)
            }
        }
    }
}
