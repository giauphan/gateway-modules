//! Cryptographic helpers: GitHub HMAC-SHA256 webhook verification, SHA-256 hashing, Base64 decode.

use crate::domain::DomainError;
use ring::{digest, hmac};

/// Constant-time byte slice equality check without timing short-circuits.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Computes lowercase hex-encoded SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = String::with_capacity(d.as_ref().len() * 2);
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Verifies GitHub `X-Hub-Signature-256` (`sha256=<hex>`) using constant-time HMAC-SHA256 verification.
#[must_use]
pub fn verify_github_signature(secret: &str, payload: &[u8], signature_header: &str) -> bool {
    let Some(hex_sig) = signature_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig_bytes) = decode_hex(hex_sig) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, payload, &sig_bytes).is_ok()
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, ()> {
    let trimmed = hex.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i]).ok_or(())?;
        let lo = hex_nibble(bytes[i + 1]).ok_or(())?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes standard Base64 (with or without padding) into raw bytes.
///
/// Rejects invalid Base64 characters, 1-character trailing quanta (`len % 4 == 1`),
/// mid-stream `=` padding, or any non-`=` character appearing after `=`.
///
/// # Errors
/// Returns `DomainError::Validation` on invalid Base64 characters, padding, or length.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, DomainError> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }

    let data = if let Some(first_pad) = cleaned.iter().position(|&b| b == b'=') {
        if !cleaned[first_pad..].iter().all(|&b| b == b'=') {
            return Err(DomainError::Validation(
                "invalid base64 character after '=' padding".to_string(),
            ));
        }
        let pad_count = cleaned.len() - first_pad;
        if !cleaned.len().is_multiple_of(4) || (pad_count != 1 && pad_count != 2) {
            return Err(DomainError::Validation(
                "invalid base64 padding length".to_string(),
            ));
        }
        &cleaned[..first_pad]
    } else {
        &cleaned[..]
    };

    if data.len() % 4 == 1 {
        return Err(DomainError::Validation("invalid base64 length".to_string()));
    }

    let mut out = Vec::with_capacity((data.len() * 3) / 4);
    let (chunks, rem) = data.as_chunks::<4>();
    for chunk in chunks {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let c = b64_val(chunk[2])?;
        let d = b64_val(chunk[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }

    match rem {
        [] => {}
        [c0, c1] => {
            let a = b64_val(*c0)?;
            let b = b64_val(*c1)?;
            out.push((a << 2) | (b >> 4));
        }
        [c0, c1, c2] => {
            let a = b64_val(*c0)?;
            let b = b64_val(*c1)?;
            let c = b64_val(*c2)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => {
            return Err(DomainError::Validation("invalid base64 length".to_string()));
        }
    }

    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, DomainError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(DomainError::Validation(
            "invalid base64 character".to_string(),
        )),
    }
}
