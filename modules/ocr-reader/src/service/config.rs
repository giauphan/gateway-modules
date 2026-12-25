//! Typed runtime configuration patch application & adapter hot-reload.

use super::OcrService;
use crate::domain::{validate_lang, DomainError, OcrConfig, OcrConfigPatch, PublicOcrConfig};

pub(super) fn update_config(
    service: &OcrService,
    patch: &OcrConfigPatch,
) -> Result<PublicOcrConfig, DomainError> {
    let mut next = service.config_snapshot();
    apply_config_patch(&mut next, patch)?;
    let public = next.to_public();

    if let Some(factory) = &service.adapter_factory {
        let bundle = factory.build(&next);
        match service.engine.write() {
            Ok(mut g) => *g = bundle.engine,
            Err(p) => *p.into_inner() = bundle.engine,
        }
        match service.fetcher.write() {
            Ok(mut g) => *g = bundle.fetcher,
            Err(p) => *p.into_inner() = bundle.fetcher,
        }
        match service.vision.write() {
            Ok(mut g) => *g = bundle.vision,
            Err(p) => *p.into_inner() = bundle.vision,
        }
    }

    match service.config.write() {
        Ok(mut guard) => *guard = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
    Ok(public)
}

fn apply_config_patch(next: &mut OcrConfig, patch: &OcrConfigPatch) -> Result<(), DomainError> {
    if let Some(v) = &patch.tesseract_bin {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            next.tesseract_bin = trimmed.to_string();
        }
    }
    if let Some(v) = &patch.default_lang {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            next.default_lang = validate_lang(trimmed)?;
        }
    }
    if let Some(v) = patch.max_image_bytes {
        next.max_image_bytes =
            usize::try_from(v.clamp(1024, 50 * 1024 * 1024)).unwrap_or(next.max_image_bytes);
    }
    if let Some(v) = patch.max_image_pixels {
        next.max_image_pixels = v.clamp(1024, 200 * 1024 * 1024);
    }
    if let Some(v) = patch.max_concurrency {
        next.max_concurrency = usize::try_from(v.clamp(1, 32)).unwrap_or(next.max_concurrency);
    }
    if let Some(v) = patch.max_batch_size {
        next.max_batch_size = usize::try_from(v.clamp(1, 50)).unwrap_or(next.max_batch_size);
    }
    if let Some(v) = patch.timeout_ms {
        next.timeout_ms = v.clamp(500, 60_000);
    }
    if let Some(v) = patch.allow_url_fetch {
        next.allow_url_fetch = v;
    }
    if let Some(v) = patch.default_min_confidence {
        #[allow(clippy::cast_possible_truncation)]
        {
            next.default_min_confidence = v.clamp(0.0, 100.0) as f32;
        }
    }
    if let Some(v) = &patch.http_host {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            next.http_host = trimmed.to_string();
        }
    }
    if let Some(v) = patch.http_port {
        next.http_port = u16::try_from(v.min(u64::from(u16::MAX))).unwrap_or(0);
    }
    if let Some(v) = patch.vision_enabled {
        next.vision_enabled = v;
    }
    if let Some(v) = &patch.vision_api_url {
        next.vision_api_url = v.trim().to_string();
    }
    if let Some(v) = &patch.vision_api_key {
        if !v.is_empty() {
            next.vision_api_key = v.trim().to_string();
        }
    }
    if let Some(v) = &patch.vision_model {
        next.vision_model = v.trim().to_string();
    }
    Ok(())
}
