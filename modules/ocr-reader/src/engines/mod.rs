//! OCR Engine Adapters (local Tesseract CLI and optional Vision LLM fallback).

pub mod tesseract;
pub mod vision;

pub use tesseract::{parse_tesseract_tsv, TesseractEngine};
pub use vision::VisionFallbackAdapter;
