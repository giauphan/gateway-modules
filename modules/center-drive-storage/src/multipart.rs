//! Pure-Rust `multipart/form-data` upload parser.

use crate::domain::DomainError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartUploadData {
    pub file_name: String,
    pub mime_type: String,
    pub file_bytes: Vec<u8>,
    pub folder_path: Option<String>,
    pub placement_policy: Option<String>,
    pub preferred_account_id: Option<String>,
}

pub fn parse_multipart_upload(
    content_type: &str,
    body: &[u8],
) -> Result<MultipartUploadData, DomainError> {
    let boundary = extract_boundary(content_type)?;
    let delimiter = format!("--{boundary}").into_bytes();
    let parts = split_multipart_parts(body, &delimiter)?;

    let mut file_name: Option<String> = None;
    let mut mime_type: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut folder_path: Option<String> = None;
    let mut placement_policy: Option<String> = None;
    let mut preferred_account_id: Option<String> = None;

    for raw_part in parts {
        let Some((headers_raw, payload)) = split_headers_and_body(raw_part) else {
            continue;
        };
        let meta = parse_part_headers(headers_raw);
        let Some(field_name) = meta.field_name.as_deref() else {
            continue;
        };

        if meta.file_name.is_some() || field_name == "file" {
            let clean_name = meta
                .file_name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "upload.bin".to_string());
            file_name = Some(sanitize_filename(&clean_name));
            mime_type = Some(
                meta.content_type
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "application/octet-stream".to_string()),
            );
            file_bytes = Some(payload.to_vec());
            continue;
        }

        let text = String::from_utf8_lossy(payload).trim().to_string();
        if text.is_empty() {
            continue;
        }
        match field_name {
            "folder_path" => folder_path = Some(text),
            "placement_policy" => placement_policy = Some(text),
            "preferred_account_id" => preferred_account_id = Some(text),
            "file_name" if file_name.is_none() => file_name = Some(sanitize_filename(&text)),
            _ => {}
        }
    }

    let bytes = file_bytes.ok_or_else(|| {
        DomainError::Validation("multipart/form-data must contain a 'file' part".into())
    })?;

    Ok(MultipartUploadData {
        file_name: file_name.unwrap_or_else(|| "upload.bin".to_string()),
        mime_type: mime_type.unwrap_or_else(|| "application/octet-stream".to_string()),
        file_bytes: bytes,
        folder_path,
        placement_policy,
        preferred_account_id,
    })
}

fn extract_boundary(content_type: &str) -> Result<String, DomainError> {
    for param in content_type.split(';').skip(1) {
        if let Some((key, val)) = param.trim().split_once('=') {
            if key.trim().eq_ignore_ascii_case("boundary") {
                let b = val.trim().trim_matches('"').trim();
                if !b.is_empty() && b.len() <= 128 {
                    return Ok(b.to_string());
                }
            }
        }
    }
    Err(DomainError::Validation(
        "missing or invalid multipart/form-data boundary".into(),
    ))
}

fn split_multipart_parts<'a>(
    body: &'a [u8],
    delimiter: &[u8],
) -> Result<Vec<&'a [u8]>, DomainError> {
    let mut positions = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = find_subslice(&body[cursor..], delimiter) {
        let pos = cursor + rel;
        positions.push(pos);
        cursor = pos + delimiter.len();
    }
    if positions.len() < 2 {
        return Err(DomainError::Validation(
            "malformed multipart/form-data payload".into(),
        ));
    }

    let mut parts = Vec::with_capacity(positions.len() - 1);
    for win in positions.windows(2) {
        let start_after = win[0] + delimiter.len();
        let next_start = win[1];
        if start_after >= next_start {
            continue;
        }
        let raw_slice = &body[start_after..next_start];
        if raw_slice.starts_with(b"--") {
            break;
        }
        parts.push(trim_part_framing(raw_slice));
    }
    Ok(parts)
}

fn trim_part_framing(raw_slice: &[u8]) -> &[u8] {
    let (mut slice, is_crlf) = if let Some(s) = raw_slice.strip_prefix(b"\r\n") {
        (s, true)
    } else if let Some(s) = raw_slice.strip_prefix(b"\n") {
        (s, false)
    } else {
        (raw_slice, true)
    };
    if is_crlf {
        if let Some(s) = slice.strip_suffix(b"\r\n") {
            slice = s;
        } else if let Some(s) = slice.strip_suffix(b"\n") {
            slice = s;
        }
    } else if let Some(s) = slice.strip_suffix(b"\n") {
        slice = s;
    }
    slice
}

fn split_headers_and_body(part: &[u8]) -> Option<(&[u8], &[u8])> {
    match (
        find_subslice(part, b"\r\n\r\n"),
        find_subslice(part, b"\n\n"),
    ) {
        (Some(c), Some(l)) if c <= l => Some((&part[..c], &part[c + 4..])),
        (Some(c), None) => Some((&part[..c], &part[c + 4..])),
        (Some(_) | None, Some(l)) => Some((&part[..l], &part[l + 2..])),
        (None, None) => None,
    }
}

#[derive(Default)]
struct PartMeta {
    field_name: Option<String>,
    file_name: Option<String>,
    content_type: Option<String>,
}

fn parse_part_headers(headers_raw: &[u8]) -> PartMeta {
    let mut meta = PartMeta::default();
    let text = String::from_utf8_lossy(headers_raw);
    for line in text.lines() {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let val = val.trim();
        if key == "content-disposition" {
            for seg in val.split(';').skip(1) {
                if let Some((pk, pv)) = seg.trim().split_once('=') {
                    let clean_v = pv.trim().trim_matches('"').to_string();
                    match pk.trim().to_ascii_lowercase().as_str() {
                        "name" => meta.field_name = Some(clean_v),
                        "filename" => meta.file_name = Some(clean_v),
                        _ => {}
                    }
                }
            }
        } else if key == "content-type" {
            meta.content_type = Some(val.to_string());
        }
    }
    meta
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = base.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "upload.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
