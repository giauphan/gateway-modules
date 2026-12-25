//! Batch OCR orchestration isolating per-item errors without aborting the batch.

use super::OcrService;
use crate::domain::{
    DomainError, EngineChoice, ImageSource, OcrBatchEntry, OcrBatchItem, OcrBatchRequest,
    OcrBatchResponse, OcrMode, OcrRequest, PreprocessPreset,
};

pub(super) fn recognize_batch(
    service: &OcrService,
    batch: &OcrBatchRequest,
) -> Result<OcrBatchResponse, DomainError> {
    let cfg = service.config_snapshot();
    if batch.items.is_empty() {
        return Err(DomainError::InvalidRequest(
            "items must not be empty".into(),
        ));
    }
    if batch.items.len() > cfg.max_batch_size {
        return Err(DomainError::PayloadTooLarge(format!(
            "batch size {} exceeds max_batch_size {}",
            batch.items.len(),
            cfg.max_batch_size
        )));
    }

    let mut results = Vec::with_capacity(batch.items.len());
    let mut succeeded = 0usize;
    let mut failed = 0usize;

    for (index, item) in batch.items.iter().enumerate() {
        match batch_item_to_request(item).and_then(|req| service.recognize(&req)) {
            Ok(result) => {
                succeeded += 1;
                results.push(OcrBatchEntry {
                    index,
                    id: item.id.clone(),
                    ok: true,
                    result: Some(result),
                    error: None,
                    code: None,
                });
            }
            Err(err) => {
                failed += 1;
                results.push(OcrBatchEntry {
                    index,
                    id: item.id.clone(),
                    ok: false,
                    result: None,
                    error: Some(err.to_string()),
                    code: Some(err.error_code().to_string()),
                });
            }
        }
    }

    Ok(OcrBatchResponse {
        ok: failed == 0,
        total: batch.items.len(),
        succeeded,
        failed,
        results,
    })
}

fn batch_item_to_request(item: &OcrBatchItem) -> Result<OcrRequest, DomainError> {
    let source = if let Some(b64) = &item.image_base64 {
        if !b64.trim().is_empty() {
            ImageSource::Base64(b64.clone())
        } else if let Some(url) = &item.image_url {
            ImageSource::Url(url.clone())
        } else {
            return Err(DomainError::InvalidRequest(
                "missing image_base64 or image_url".into(),
            ));
        }
    } else if let Some(url) = &item.image_url {
        ImageSource::Url(url.clone())
    } else {
        return Err(DomainError::InvalidRequest(
            "missing image_base64 or image_url".into(),
        ));
    };

    Ok(OcrRequest {
        source,
        mode: item
            .mode
            .as_deref()
            .map_or(OcrMode::Auto, OcrMode::parse_lossy),
        engine: item
            .engine
            .as_deref()
            .map_or(EngineChoice::Auto, EngineChoice::parse_lossy),
        lang: item.lang.clone(),
        psm: item.psm,
        whitelist: item.whitelist.clone(),
        allow_decimal: item.allow_decimal.unwrap_or(false),
        preprocess: item
            .preprocess
            .as_deref()
            .map_or(PreprocessPreset::Auto, PreprocessPreset::parse_lossy),
        crop: item.crop,
        min_confidence: item.min_confidence,
        include_words: item.include_words.unwrap_or(false),
        multi_pass: item.multi_pass.unwrap_or(false),
    })
}
