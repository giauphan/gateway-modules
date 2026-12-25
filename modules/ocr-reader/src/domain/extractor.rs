//! Mode-aware text normalization and number/code/OTP extraction.

use super::OcrMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionSummary {
    pub text: String,
    pub value: Option<String>,
    pub numbers: Vec<String>,
    pub code: Option<String>,
    pub candidates: Vec<String>,
}

/// Normalizes raw OCR text and extracts numeric or alphanumeric targets according to `mode`.
#[must_use]
pub fn extract_by_mode(raw: &str, mode: OcrMode, allow_decimal: bool) -> ExtractionSummary {
    let normalized = normalize_whitespace(raw, mode);
    let numbers = extract_numbers(&normalized, allow_decimal);
    let candidates = extract_code_candidates(&normalized);

    match mode {
        OcrMode::Number => {
            let compact = compact_number(&normalized, allow_decimal);
            let value = if compact.is_empty() {
                numbers.first().cloned()
            } else {
                Some(compact)
            };
            let primary_text = value.clone().unwrap_or_else(|| normalized.clone());
            ExtractionSummary {
                text: primary_text,
                value,
                numbers,
                code: None,
                candidates,
            }
        }
        OcrMode::Alphanumeric | OcrMode::Code => {
            let compact_code: String = normalized
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect();
            let code = if compact_code.is_empty() {
                candidates.first().cloned()
            } else {
                Some(compact_code)
            };
            let primary_text = code.clone().unwrap_or_else(|| normalized.clone());
            ExtractionSummary {
                text: primary_text,
                value: None,
                numbers,
                code,
                candidates,
            }
        }
        OcrMode::Auto | OcrMode::Text | OcrMode::Structured => {
            let value = numbers.first().cloned();
            let code = candidates.first().cloned();
            ExtractionSummary {
                text: normalized,
                value,
                numbers,
                code,
                candidates,
            }
        }
    }
}

fn normalize_whitespace(raw: &str, mode: OcrMode) -> String {
    let lines: Vec<String> = raw
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<&str>>().join(" "))
        .filter(|line| !line.is_empty())
        .collect();
    match mode {
        OcrMode::Number | OcrMode::Alphanumeric | OcrMode::Code => lines.join(" "),
        OcrMode::Auto | OcrMode::Text | OcrMode::Structured => lines.join("\n"),
    }
}

fn compact_number(text: &str, allow_decimal: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_digit()
            || (allow_decimal && (ch == '.' || ch == ',' || (ch == '-' && out.is_empty())))
        {
            out.push(ch);
        }
    }
    out
}

fn extract_numbers(text: &str, allow_decimal: bool) -> Vec<String> {
    let mut found = Vec::new();
    let mut current = String::new();
    let mut has_digit = false;

    for ch in text.chars() {
        let is_part = ch.is_ascii_digit()
            || (allow_decimal
                && ((ch == '.' || ch == ',') && has_digit || (ch == '-' && current.is_empty())));
        if is_part {
            if ch.is_ascii_digit() {
                has_digit = true;
            }
            current.push(ch);
        } else if has_digit {
            let trimmed = current
                .trim_end_matches(['.', ','])
                .trim_start_matches(['.', ',']);
            if !trimmed.is_empty() && !found.iter().any(|s| s == trimmed) {
                found.push(trimmed.to_string());
            }
            current.clear();
            has_digit = false;
        } else {
            current.clear();
        }
    }

    if has_digit {
        let trimmed = current
            .trim_end_matches(['.', ','])
            .trim_start_matches(['.', ',']);
        if !trimmed.is_empty() && !found.iter().any(|s| s == trimmed) {
            found.push(trimmed.to_string());
        }
    }
    found
}

fn extract_code_candidates(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if raw_token.len() >= 4
            && raw_token.len() <= 16
            && raw_token.bytes().any(|b| b.is_ascii_digit())
            && !out.iter().any(|s| s == raw_token)
        {
            out.push(raw_token.to_string());
        }
    }
    out
}
