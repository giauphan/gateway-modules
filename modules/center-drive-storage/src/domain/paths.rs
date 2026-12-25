//! Validated domain value objects: `AccountId`, `VirtualPath`, and `SafeFileName`.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::errors::DomainError;

const MAX_ACCOUNT_ID_LEN: usize = 96;
const MAX_SEGMENT_LEN: usize = 128;
const MAX_PATH_SEGMENTS: usize = 16;
const MAX_FILE_NAME_LEN: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AccountId(String);

impl AccountId {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > MAX_ACCOUNT_ID_LEN {
            return Err(DomainError::Validation(format!(
                "account_id length must be 1..={MAX_ACCOUNT_ID_LEN}"
            )));
        }
        if trimmed.starts_with('.') || trimmed.starts_with('-') {
            return Err(DomainError::Validation(
                "account_id must not start with '.' or '-'".to_string(),
            ));
        }
        if !trimmed.bytes().all(is_valid_account_id_byte) {
            return Err(DomainError::Validation(
                "account_id contains invalid characters; allowed: [a-zA-Z0-9._@-]".to_string(),
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

const fn is_valid_account_id_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-')
}

pub fn derive_account_id_from_email(email: &str) -> Option<AccountId> {
    let normalized: String = email
        .trim()
        .to_ascii_lowercase()
        .bytes()
        .map(|b| {
            if is_valid_account_id_byte(b) {
                char::from(b)
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = normalized.trim_start_matches(['.', '-']);
    if trimmed.is_empty() {
        return None;
    }
    let truncated = trimmed.get(..MAX_ACCOUNT_ID_LEN).unwrap_or(trimmed);
    AccountId::parse(truncated).ok()
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VirtualPath(String);

impl VirtualPath {
    pub fn root() -> Self {
        Self("/".to_string())
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.contains('\\') || raw.chars().any(char::is_control) {
            return Err(DomainError::Validation(
                "virtual path must not contain backslashes or control characters".to_string(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "/" {
            return Ok(Self::root());
        }
        let mut normalized = Vec::new();
        for seg in trimmed.split('/') {
            if seg.is_empty() {
                continue;
            }
            validate_path_segment(seg)?;
            normalized.push(seg);
        }
        if normalized.len() > MAX_PATH_SEGMENTS {
            return Err(DomainError::Validation(format!(
                "virtual path exceeds maximum depth of {MAX_PATH_SEGMENTS} segments"
            )));
        }
        if normalized.is_empty() {
            return Ok(Self::root());
        }
        Ok(Self(format!("/{}", normalized.join("/"))))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    pub fn segments(&self) -> Vec<&str> {
        if self.is_root() {
            return Vec::new();
        }
        self.0.trim_start_matches('/').split('/').collect()
    }

    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        match self.0.rsplit_once('/') {
            Some(("", _)) | None => Some(Self::root()),
            Some((prefix, _)) => Some(Self(prefix.to_string())),
        }
    }

    pub fn join_file(&self, file: &SafeFileName) -> String {
        if self.is_root() {
            format!("/{}", file.as_str())
        } else {
            format!("{}/{}", self.0, file.as_str())
        }
    }
}

impl fmt::Display for VirtualPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_path_segment(seg: &str) -> Result<(), DomainError> {
    if seg == "." || seg == ".." {
        return Err(DomainError::Validation(
            "virtual path must not contain '.' or '..' segments".to_string(),
        ));
    }
    if seg.len() > MAX_SEGMENT_LEN {
        return Err(DomainError::Validation(format!(
            "virtual path segment exceeds {MAX_SEGMENT_LEN} bytes"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SafeFileName(String);

impl SafeFileName {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.contains('/') || raw.contains('\\') || raw.chars().any(char::is_control) {
            return Err(DomainError::Validation(
                "file name must not contain path separators or control characters".to_string(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_FILE_NAME_LEN {
            return Err(DomainError::Validation(format!(
                "file name length must be 1..={MAX_FILE_NAME_LEN} bytes"
            )));
        }
        if trimmed == "." || trimmed == ".." {
            return Err(DomainError::Validation(
                "file name must not be '.' or '..'".to_string(),
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn guess_mime_type(&self) -> &'static str {
        let lower = self.0.to_ascii_lowercase();
        if lower.ends_with(".tar.gz") {
            return "application/gzip";
        }
        let Some((_, ext)) = lower.rsplit_once('.') else {
            return "application/octet-stream";
        };
        match ext {
            "mp4" => "video/mp4",
            "mkv" => "video/x-matroska",
            "webm" => "video/webm",
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            "gif" => "image/gif",
            "pdf" => "application/pdf",
            "json" => "application/json",
            "txt" | "md" => "text/plain",
            "csv" => "text/csv",
            "zip" => "application/zip",
            "mp3" => "audio/mpeg",
            "wav" => "audio/wav",
            _ => "application/octet-stream",
        }
    }
}

impl fmt::Display for SafeFileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn account_id_and_virtual_path_rules() {
        assert!(AccountId::parse("drive.1@example.com").is_ok());
        assert!(AccountId::parse(".bad").is_err());
        assert!(AccountId::parse("-bad").is_err());
        assert_eq!(VirtualPath::parse("  /a//b/ ").unwrap().as_str(), "/a/b");
        assert!(VirtualPath::parse("/a/b\n").is_err());
        assert!(VirtualPath::parse("/a/../b").is_err());
        assert!(SafeFileName::parse("../x").is_err());
        assert!(SafeFileName::parse("report.pdf\n").is_err());
        assert_eq!(
            SafeFileName::parse("video.mp4").unwrap().guess_mime_type(),
            "video/mp4"
        );
    }
}
