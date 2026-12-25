//! Infrastructure Adapter Composition Factory (implements `OcrAdapterFactoryPort` & `ImageCodecPort`).

use crate::domain::{ImageFormat, OcrConfig};
use crate::engines::{TesseractEngine, VisionFallbackAdapter};
use crate::fetcher::SsrfSafeImageFetcher;
use crate::ports::{
    ImageCodecPort, ImageFetcherPort, OcrAdapterBundle, OcrAdapterFactoryPort, OcrEnginePort,
    VisionFallbackPort,
};
use crate::rpc::decode_base64_image;
use std::sync::Arc;

/// Production factory wiring local Tesseract, SSRF-safe HTTP fetcher, and Vision LLM fallback.
#[derive(Debug, Default)]
pub struct DefaultAdapterFactory;

impl OcrAdapterFactoryPort for DefaultAdapterFactory {
    fn build(&self, cfg: &OcrConfig) -> OcrAdapterBundle {
        let engine: Arc<dyn OcrEnginePort> = Arc::new(TesseractEngine::new(
            &cfg.tesseract_bin,
            cfg.max_concurrency,
        ));
        let fetcher: Arc<dyn ImageFetcherPort> =
            Arc::new(SsrfSafeImageFetcher::new(cfg.allow_url_fetch));
        let vision: Arc<dyn VisionFallbackPort> = Arc::new(VisionFallbackAdapter::new(
            cfg.vision_enabled,
            &cfg.vision_api_url,
            &cfg.vision_api_key,
            &cfg.vision_model,
        ));
        OcrAdapterBundle {
            engine,
            fetcher,
            vision,
        }
    }
}

/// Production base64 / data-URI decoder delegating to the RPC boundary codec.
#[derive(Debug, Default)]
pub struct DefaultImageCodec;

impl ImageCodecPort for DefaultImageCodec {
    fn decode_base64(
        &self,
        raw: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, ImageFormat), crate::domain::DomainError> {
        decode_base64_image(raw, max_bytes)
    }
}
