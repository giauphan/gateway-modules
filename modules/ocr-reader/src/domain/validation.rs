//! Input boundary validation: magic bytes, base64, crop, lang/PSM/whitelist, and SSRF URL checks.

use super::{CropRect, DomainError, ImageFormat};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Parsed and validated HTTP/HTTPS target URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedHttpUrl {
    #[must_use]
    pub fn host_header(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host_disp
        } else {
            format!("{host_disp}:{}", self.port)
        }
    }
}

/// Detects supported raster image formats strictly via magic bytes.
#[must_use]
pub fn detect_image_format(bytes: &[u8]) -> Option<ImageFormat> {
    if bytes.len() >= 8 && bytes[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(ImageFormat::Png);
    }
    if bytes.len() >= 3 && bytes[..3] == [0xFF, 0xD8, 0xFF] {
        return Some(ImageFormat::Jpeg);
    }
    if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        return Some(ImageFormat::Gif);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(ImageFormat::Webp);
    }
    if bytes.len() >= 2 && &bytes[..2] == b"BM" {
        return Some(ImageFormat::Bmp);
    }
    if bytes.len() >= 4
        && (bytes[..4] == [b'I', b'I', 0x2A, 0x00] || bytes[..4] == [b'M', b'M', 0x00, 0x2A])
    {
        return Some(ImageFormat::Tiff);
    }
    None
}

/// Validates non-empty image byte buffer against size ceiling and magic bytes.
///
/// # Errors
/// Returns `InvalidRequest`, `PayloadTooLarge`, or `UnsupportedMediaType`.
pub fn validate_image_bytes(bytes: &[u8], max_bytes: usize) -> Result<ImageFormat, DomainError> {
    if bytes.is_empty() {
        return Err(DomainError::InvalidRequest("image payload is empty".into()));
    }
    if bytes.len() > max_bytes {
        return Err(DomainError::PayloadTooLarge(format!(
            "image size {} bytes exceeds limit of {max_bytes} bytes",
            bytes.len()
        )));
    }
    detect_image_format(bytes).ok_or_else(|| {
        DomainError::UnsupportedMediaType(
            "expected PNG, JPEG, GIF, WebP, BMP, or TIFF image magic bytes".into(),
        )
    })
}

/// Validates Tesseract language string (e.g. `eng`, `eng+vie`, `chi_sim`).
///
/// # Errors
/// Returns `InvalidRequest` if empty, too long, or contains disallowed characters.
pub fn validate_lang(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(DomainError::InvalidRequest(
            "lang must be 1..=64 characters".into(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.starts_with('+') || trimmed.ends_with('+') {
        return Err(DomainError::InvalidRequest(
            "lang contains invalid leading or trailing delimiter".into(),
        ));
    }
    let ok = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'+' || b == b'-');
    if !ok || trimmed.contains("++") {
        return Err(DomainError::InvalidRequest(
            "lang may only contain ASCII letters, digits, '_', '-', and single '+'".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates Tesseract page segmentation mode (`0..=13`).
///
/// # Errors
/// Returns `InvalidRequest` if outside `0..=13`.
pub fn validate_psm(psm: u8) -> Result<u8, DomainError> {
    if psm > 13 {
        return Err(DomainError::InvalidRequest(format!(
            "psm {psm} out of range (expected 0..=13)"
        )));
    }
    Ok(psm)
}

/// Strips control characters and enforces a safe ceiling on `tessedit_char_whitelist`.
///
/// # Errors
/// Returns `InvalidRequest` if whitelist exceeds 256 characters.
pub fn sanitize_whitelist(raw: &str) -> Result<String, DomainError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    if cleaned.chars().count() > 256 {
        return Err(DomainError::InvalidRequest(
            "whitelist exceeds 256 characters".into(),
        ));
    }
    Ok(cleaned)
}

/// Validates a crop rectangle against decoded image dimensions.
///
/// # Errors
/// Returns `InvalidRequest` if zero-sized or out of bounds.
pub fn validate_crop(crop: CropRect, img_w: u32, img_h: u32) -> Result<CropRect, DomainError> {
    if crop.width == 0 || crop.height == 0 {
        return Err(DomainError::InvalidRequest(
            "crop width and height must be > 0".into(),
        ));
    }
    let right = crop
        .x
        .checked_add(crop.width)
        .ok_or_else(|| DomainError::InvalidRequest("crop x + width overflows".into()))?;
    let bottom = crop
        .y
        .checked_add(crop.height)
        .ok_or_else(|| DomainError::InvalidRequest("crop y + height overflows".into()))?;
    if right > img_w || bottom > img_h {
        return Err(DomainError::InvalidRequest(format!(
            "crop ({},{},{},{}) exceeds image dimensions {img_w}x{img_h}",
            crop.x, crop.y, crop.width, crop.height
        )));
    }
    Ok(crop)
}

/// Parses an HTTP/HTTPS URL cleanly and blocks malformed schemes/userinfo/control chars.
///
/// # Errors
/// Returns `InvalidRequest` or `SsrfBlocked`.
pub fn validate_and_parse_url(raw: &str, block_ssrf: bool) -> Result<ParsedHttpUrl, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(DomainError::InvalidRequest(
            "URL must be 1..=2048 bytes".into(),
        ));
    }
    if trimmed.bytes().any(|b| b <= 0x1F || b == 0x7F || b == b' ') {
        return Err(DomainError::InvalidRequest(
            "URL contains whitespace or control characters".into(),
        ));
    }

    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DomainError::SsrfBlocked(
            "only http:// and https:// URLs are allowed".into(),
        ));
    };

    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let pq = match tail.find('#') {
                Some(h) => &tail[..h],
                None => tail,
            };
            let normalized = if pq.is_empty() {
                "/".to_string()
            } else if pq.starts_with('?') {
                format!("/{pq}")
            } else {
                pq.to_string()
            };
            (auth, normalized)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(DomainError::InvalidRequest(
            "URL authority is empty or contains forbidden userinfo".into(),
        ));
    }

    let (host, port_opt) = parse_authority(authority)?;
    let port = port_opt.unwrap_or(if https { 443 } else { 80 });
    if port == 0 {
        return Err(DomainError::InvalidRequest("URL port must be > 0".into()));
    }

    if block_ssrf {
        let lower = host.to_ascii_lowercase();
        if lower == "localhost"
            || lower.strip_suffix(".localhost").is_some()
            || lower.strip_suffix(".local").is_some()
            || lower.strip_suffix(".internal").is_some()
        {
            return Err(DomainError::SsrfBlocked(format!(
                "hostname '{host}' is blocked"
            )));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_forbidden_ip(ip) {
                return Err(DomainError::SsrfBlocked(format!("IP '{ip}' is blocked")));
            }
        }
    }

    Ok(ParsedHttpUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn parse_authority(authority: &str) -> Result<(String, Option<u16>), DomainError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((host, tail)) = after_open.split_once(']') else {
            return Err(DomainError::InvalidRequest("unclosed IPv6 literal".into()));
        };
        if host.is_empty() {
            return Err(DomainError::InvalidRequest("empty IPv6 literal".into()));
        }
        if tail.is_empty() {
            return Ok((host.to_string(), None));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(DomainError::InvalidRequest("invalid IPv6 port".into()));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|_| DomainError::InvalidRequest("invalid URL port".into()))?;
        return Ok((host.to_string(), Some(port)));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err(DomainError::InvalidRequest("empty URL host".into()));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| DomainError::InvalidRequest("invalid URL port".into()))?;
        Ok((host.to_string(), Some(port)))
    } else {
        Ok((authority.to_string(), None))
    }
}

/// Returns `true` for loopback, private, link-local, metadata, CGNAT, multicast, or unspecified IPs.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

const fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || oct[0] == 0
        || (oct[0] == 100 && oct[1] >= 64 && oct[1] <= 127)
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
}

const fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}
