//! Type-driven domain identifiers ("Parse, Don't Validate").
//!
//! All identifiers wrap a private `String` and enforce strict character and length
//! invariants at construction and deserialization boundaries.

use crate::domain::error::DomainError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

fn validate_slug(raw: &str, max_len: usize) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidIdentifier {
            value: raw.to_string(),
            reason: "cannot be empty",
        });
    }
    if trimmed.len() > max_len {
        return Err(DomainError::InvalidIdentifier {
            value: raw.to_string(),
            reason: "exceeds maximum length",
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(DomainError::InvalidIdentifier {
            value: raw.to_string(),
            reason: "must contain only ASCII alphanumeric, '-', '_', or '.'",
        });
    }
    if trimmed.contains("..") || trimmed.starts_with('.') {
        return Err(DomainError::InvalidIdentifier {
            value: raw.to_string(),
            reason: "cannot start with '.' or contain '..'",
        });
    }
    Ok(trimmed.to_string())
}

macro_rules! define_slug_id {
    ($name:ident, $max_len:expr) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Parses and validates an identifier from raw input.
            ///
            /// # Errors
            /// Returns `DomainError::InvalidIdentifier` when empty, over-length, or containing unsafe characters.
            pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
                validate_slug(raw.as_ref(), $max_len).map(Self)
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = DomainError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::parse(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = DomainError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }

        impl TryFrom<String> for $name {
            type Error = DomainError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::parse(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_slug_id!(WorkerId, 64);
define_slug_id!(PipelineId, 64);
define_slug_id!(CronJobId, 64);
define_slug_id!(RunId, 80);
define_slug_id!(TaskId, 80);

/// Validated email address rejecting HTML markup, quotes, control characters, and whitespace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmailAddress(String);

impl EmailAddress {
    /// Parses and validates an email address.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if malformed or containing unsafe characters.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let s = raw.as_ref();
        if s.is_empty() || s.len() > 254 {
            return Err(DomainError::Validation(format!(
                "invalid Google account email '{s}'"
            )));
        }
        let has_unsafe = s.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\' | ';' | '&')
        });
        let Some((local, domain)) = s.split_once('@') else {
            return Err(DomainError::Validation(format!(
                "invalid Google account email '{s}'"
            )));
        };
        let domain_valid = !domain.is_empty()
            && !domain.contains('@')
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
            && !domain.starts_with('-')
            && !domain.ends_with('-');
        if has_unsafe || local.is_empty() || !domain_valid {
            return Err(DomainError::Validation(format!(
                "invalid Google account email '{s}'"
            )));
        }
        Ok(Self(s.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for EmailAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for EmailAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated CI/CD secret name (`[A-Z_][A-Z0-9_]{0,63}`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretName(String);

impl SecretName {
    /// Parses a secret environment variable name, normalizing ASCII lowercase to uppercase.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidIdentifier` if empty, over 64 chars, or invalid env identifier.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(DomainError::InvalidIdentifier {
                value: raw.as_ref().to_string(),
                reason: "secret name must be 1..=64 characters",
            });
        }
        let normalized = trimmed.to_ascii_uppercase();
        let mut bytes = normalized.bytes();
        let first_ok = bytes
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_');
        let rest_ok = bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !first_ok || !rest_ok {
            return Err(DomainError::InvalidIdentifier {
                value: raw.as_ref().to_string(),
                reason: "secret name must match [A-Z_][A-Z0-9_]*",
            });
        }
        Ok(Self(normalized))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SecretName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}
