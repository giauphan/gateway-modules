//! Parameter resolution (using validated Newtypes), variant scoring, and result projection.

use crate::domain::{
    extract_by_mode, sanitize_whitelist, DomainError, ImageFormat, OcrConfig, OcrLang, OcrMode,
    OcrRequest, OcrResult, PageSegMode,
};
use crate::ports::{EngineInput, EngineOutput, OcrEnginePort, PreprocessedImage};
use std::time::Instant;

pub(super) struct ResolvedOcrParams {
    pub lang: OcrLang,
    pub psm: PageSegMode,
    pub whitelist: Option<String>,
    pub min_confidence: f32,
}

pub(super) fn resolve_request_params(
    req: &OcrRequest,
    cfg: &OcrConfig,
) -> Result<ResolvedOcrParams, DomainError> {
    let lang = match &req.lang {
        Some(l) if !l.trim().is_empty() => OcrLang::parse(l)?,
        _ => OcrLang::parse(&cfg.default_lang)?,
    };
    let psm = PageSegMode::parse(req.psm.unwrap_or_else(|| req.mode.default_psm()))?;
    let whitelist = match &req.whitelist {
        Some(w) => {
            let clean = sanitize_whitelist(w)?;
            if clean.is_empty() {
                None
            } else {
                Some(clean)
            }
        }
        None => req
            .mode
            .default_whitelist(req.allow_decimal)
            .map(ToString::to_string),
    };
    let min_confidence = req
        .min_confidence
        .unwrap_or(cfg.default_min_confidence)
        .clamp(0.0, 100.0);
    Ok(ResolvedOcrParams {
        lang,
        psm,
        whitelist,
        min_confidence,
    })
}

pub(super) fn run_tesseract_variants(
    engine: &dyn OcrEnginePort,
    variants: &[PreprocessedImage],
    mode: OcrMode,
    lang: &str,
    psm: u8,
    whitelist: Option<&str>,
    timeout_ms: u64,
) -> Result<(EngineOutput, String), DomainError> {
    let mut best_out: Option<EngineOutput> = None;
    let mut best_label = variants
        .first()
        .map_or_else(String::new, |v| v.label.clone());
    let mut best_score = f32::NEG_INFINITY;

    for variant in variants {
        let out = engine.recognize(EngineInput {
            png_bytes: &variant.png_bytes,
            lang,
            psm,
            whitelist,
            timeout_ms,
        })?;
        let is_high_conf = out.confidence >= 92.0 && !out.raw_text.trim().is_empty();
        let score = score_output(&out, mode);
        if best_out.is_none() || score > best_score {
            best_score = score;
            best_label.clone_from(&variant.label);
            best_out = Some(out);
        }
        if is_high_conf {
            break;
        }
    }

    let chosen =
        best_out.ok_or_else(|| DomainError::EngineFailed("no OCR output produced".into()))?;
    Ok((chosen, best_label))
}

fn score_output(out: &EngineOutput, mode: OcrMode) -> f32 {
    let trimmed = out.raw_text.trim();
    if trimmed.is_empty() {
        return -1.0;
    }
    let summary = extract_by_mode(trimmed, mode, false);
    let bonus = match mode {
        OcrMode::Number if summary.value.as_ref().is_some_and(|v| !v.is_empty()) => 5.0,
        OcrMode::Alphanumeric | OcrMode::Code
            if summary.code.as_ref().is_some_and(|v| !v.is_empty()) =>
        {
            5.0
        }
        _ => 0.0,
    };
    out.confidence + bonus
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_result(
    req: &OcrRequest,
    engine_used: &str,
    out: &EngineOutput,
    lang: &str,
    orig_width: u32,
    orig_height: u32,
    format: ImageFormat,
    preprocess_applied: &str,
    fallback_triggered: bool,
    start: Instant,
) -> OcrResult {
    let summary = extract_by_mode(&out.raw_text, req.mode, req.allow_decimal);
    let include_layout = req.include_words || req.mode == OcrMode::Structured;
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    OcrResult {
        ok: true,
        mode: req.mode.as_str().to_string(),
        engine_used: engine_used.to_string(),
        text: summary.text,
        raw_text: out.raw_text.clone(),
        value: summary.value,
        numbers: summary.numbers,
        code: summary.code,
        candidates: summary.candidates,
        confidence: out.confidence,
        lang: lang.to_string(),
        width: orig_width,
        height: orig_height,
        format: format.mime_type().to_string(),
        preprocess_applied: preprocess_applied.to_string(),
        fallback_triggered,
        duration_ms,
        lines: if include_layout {
            out.lines.clone()
        } else {
            Vec::new()
        },
        words: if include_layout {
            out.words.clone()
        } else {
            Vec::new()
        },
    }
}
