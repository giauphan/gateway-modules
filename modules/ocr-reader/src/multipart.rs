//! Bounded RFC 7578 `multipart/form-data` parser for image uploads and OCR form fields.

use crate::domain::DomainError;
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct ParsedMultipart {
    pub image_bytes: Option<Vec<u8>>,
    pub image_content_type: Option<String>,
    pub fields: HashMap<String, String>,
}

/// Extracts boundary token from a `Content-Type: multipart/form-data; boundary=...` header.
#[must_use]
pub fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.contains("multipart/form-data") {
        return None;
    }
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        if trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case("boundary=") {
            let val = trimmed[9..].trim().trim_matches('"');
            if !val.is_empty() && val.len() <= 200 {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Parses a `multipart/form-data` body safely.
///
/// # Errors
/// Returns `DomainError::InvalidRequest` on malformed multipart structure.
pub fn parse_multipart(body: &[u8], boundary: &str) -> Result<ParsedMultipart, DomainError> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parsed = ParsedMultipart::default();

    let mut pos = find_bytes(body, delim_bytes, 0)
        .ok_or_else(|| DomainError::InvalidRequest("multipart boundary not found".into()))?;

    while pos < body.len() {
        pos += delim_bytes.len();
        if body[pos..].starts_with(b"--") {
            break;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            return Err(DomainError::InvalidRequest(
                "malformed multipart delimiter".into(),
            ));
        }

        let Some(next_delim) = find_bytes(body, delim_bytes, pos) else {
            break;
        };
        let mut part_slice = &body[pos..next_delim];
        if part_slice.ends_with(b"\r\n") {
            part_slice = &part_slice[..part_slice.len() - 2];
        } else if part_slice.ends_with(b"\n") {
            part_slice = &part_slice[..part_slice.len() - 1];
        }

        if let Some((header_bytes, payload)) = split_headers_body(part_slice) {
            let header_str = String::from_utf8_lossy(header_bytes);
            let mut field_name: Option<String> = None;
            let mut part_ct: Option<String> = None;

            for line in header_str.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key_low = k.trim().to_ascii_lowercase();
                    if key_low == "content-disposition" {
                        field_name = extract_disposition_name(v);
                    } else if key_low == "content-type" {
                        part_ct = Some(v.trim().to_string());
                    }
                }
            }

            if let Some(name) = field_name {
                let low = name.to_ascii_lowercase();
                if matches!(low.as_str(), "image" | "file" | "upload")
                    && parsed.image_bytes.is_none()
                {
                    parsed.image_bytes = Some(payload.to_vec());
                    parsed.image_content_type = part_ct;
                } else {
                    parsed
                        .fields
                        .insert(low, String::from_utf8_lossy(payload).trim().to_string());
                }
            }
        }

        pos = next_delim;
    }

    Ok(parsed)
}

fn find_bytes(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|rel| start + rel)
}

fn split_headers_body(part: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(idx) = find_bytes(part, b"\r\n\r\n", 0) {
        return Some((&part[..idx], &part[(idx + 4)..]));
    }
    if let Some(idx) = find_bytes(part, b"\n\n", 0) {
        return Some((&part[..idx], &part[(idx + 2)..]));
    }
    None
}

fn extract_disposition_name(value: &str) -> Option<String> {
    for param in value.split(';').skip(1) {
        let trimmed = param.trim();
        if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("name=") {
            let name = trimmed[5..].trim().trim_matches('"');
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}
