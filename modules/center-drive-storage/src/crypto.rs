//! Constant-time comparisons, SHA-256 digests, and `AES-256-GCM` token vault (`enc:v1:...`).

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};

use crate::domain::DomainError;

pub const TOKEN_PREFIX: &str = "enc:v1:";
const TOKEN_AAD: &[u8] = b"center-drive-storage:token:v1";
const KEY_LEN: usize = 32;
const MIN_KEYFILE_SECRET_LEN: usize = 32;
const DECRYPT_ERR_MSG: &str = "failed to decrypt stored token (master key mismatch or corrupted)";

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut acc = a.len() ^ b.len();
    for idx in 0..max_len {
        let lhs = a.get(idx).copied().unwrap_or(0);
        let rhs = b.get(idx).copied().unwrap_or(0);
        acc |= usize::from(lhs ^ rhs);
    }
    acc == 0
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex(digest(&SHA256, bytes).as_ref())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(hex_nibble(byte >> 4));
        out.push(hex_nibble(byte & 0x0f));
    }
    out
}

const fn hex_nibble(val: u8) -> char {
    match val {
        0..=9 => (b'0' + val) as char,
        10..=15 => (b'a' + (val - 10)) as char,
        _ => '0',
    }
}

fn derive_key(secret: &str) -> [u8; KEY_LEN] {
    let hash = digest(&SHA256, secret.as_bytes());
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(hash.as_ref());
    key
}

fn build_aead_key(key_bytes: &[u8; KEY_LEN]) -> Result<LessSafeKey, DomainError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| DomainError::Storage(DECRYPT_ERR_MSG.to_string()))?;
    Ok(LessSafeKey::new(unbound))
}

pub fn resolve_master_keyfile_path(state_root: &Path, gw_state_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = gw_state_dir.filter(|p| !p.as_os_str().is_empty()) {
        return dir.join(".keys").join("center-drive-storage.master.key");
    }
    state_root.join(".state").join("master.key")
}

#[derive(Clone)]
pub struct TokenVault {
    key: Option<[u8; KEY_LEN]>,
}

impl TokenVault {
    pub fn from_optional_secret(secret: Option<&str>) -> Self {
        let key = secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(derive_key);
        Self { key }
    }

    pub fn from_env() -> Self {
        let secret = std::env::var("CENTER_DRIVE_MASTER_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("GW_MASTER_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        Self::from_optional_secret(secret.as_deref())
    }

    pub fn from_keyfile(keyfile_path: &Path) -> Result<Self, DomainError> {
        if let Some(parent) = keyfile_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| DomainError::Storage(format!("mkdir vault key dir: {e}")))?;
                enforce_unix_mode(parent, 0o700)?;
            }
        }
        if keyfile_path.is_file() {
            return read_validated_keyfile(keyfile_path);
        }

        let rng = SystemRandom::new();
        let mut raw_key = [0u8; KEY_LEN];
        rng.fill(&mut raw_key).map_err(|_| {
            DomainError::Storage("failed to generate CSPRNG master key".to_string())
        })?;
        let hex_secret = encode_hex(&raw_key);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(keyfile_path) {
            Ok(mut file) => {
                file.write_all(hex_secret.as_bytes())
                    .and_then(|()| file.write_all(b"\n"))
                    .and_then(|()| file.sync_all())
                    .map_err(|e| DomainError::Storage(format!("write vault keyfile: {e}")))?;
                enforce_unix_mode(keyfile_path, 0o600)?;
                Ok(Self::from_optional_secret(Some(&hex_secret)))
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                read_validated_keyfile(keyfile_path)
            }
            Err(err) => Err(DomainError::Storage(format!("create vault keyfile: {err}"))),
        }
    }

    pub fn from_env_or_keyfile(state_root: &Path, gw_state_dir: Option<&Path>) -> Self {
        let env_vault = Self::from_env();
        if env_vault.is_enabled() {
            return env_vault;
        }
        let keyfile = resolve_master_keyfile_path(state_root, gw_state_dir);
        match Self::from_keyfile(&keyfile) {
            Ok(vault) => vault,
            Err(err) => {
                eprintln!(
                    "[center-drive-storage] Vault keyfile {} unavailable ({err}); running unkeyed",
                    keyfile.display()
                );
                Self::from_optional_secret(None)
            }
        }
    }

    pub const fn is_enabled(&self) -> bool {
        self.key.is_some()
    }

    pub fn seal_token(&self, plaintext: &str) -> Result<String, DomainError> {
        if plaintext.is_empty() || plaintext.starts_with(TOKEN_PREFIX) {
            return Ok(plaintext.to_string());
        }
        let Some(ref key_bytes) = self.key else {
            return Ok(plaintext.to_string());
        };
        let key = build_aead_key(key_bytes)?;
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| DomainError::Storage("failed to generate CSPRNG nonce".to_string()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plaintext.as_bytes().to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(TOKEN_AAD), &mut in_out)
            .map_err(|_| DomainError::Storage("failed to encrypt token payload".to_string()))?;
        Ok(format!(
            "{TOKEN_PREFIX}{}:{}",
            URL_SAFE_NO_PAD.encode(nonce_bytes),
            URL_SAFE_NO_PAD.encode(&in_out)
        ))
    }

    pub fn open_token(&self, stored: &str) -> Result<String, DomainError> {
        let Some(rest) = stored.strip_prefix(TOKEN_PREFIX) else {
            return Ok(stored.to_string());
        };
        let Some(ref key_bytes) = self.key else {
            return Err(DomainError::Storage(DECRYPT_ERR_MSG.to_string()));
        };
        let (nonce_b64, ct_b64) = rest
            .split_once(':')
            .ok_or_else(|| DomainError::Storage(DECRYPT_ERR_MSG.to_string()))?;
        let nonce_raw = URL_SAFE_NO_PAD
            .decode(nonce_b64)
            .map_err(|_| DomainError::Storage(DECRYPT_ERR_MSG.to_string()))?;
        let nonce_bytes: [u8; NONCE_LEN] = nonce_raw
            .try_into()
            .map_err(|_| DomainError::Storage(DECRYPT_ERR_MSG.to_string()))?;
        let mut in_out = URL_SAFE_NO_PAD
            .decode(ct_b64)
            .map_err(|_| DomainError::Storage(DECRYPT_ERR_MSG.to_string()))?;
        let key = build_aead_key(key_bytes)?;
        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(TOKEN_AAD),
                &mut in_out,
            )
            .map_err(|_| DomainError::Storage(DECRYPT_ERR_MSG.to_string()))?;
        String::from_utf8(plaintext.to_vec())
            .map_err(|_| DomainError::Storage(DECRYPT_ERR_MSG.to_string()))
    }
}

fn read_validated_keyfile(path: &Path) -> Result<TokenVault, DomainError> {
    enforce_unix_mode(path, 0o600)?;
    let raw = fs::read_to_string(path)
        .map_err(|e| DomainError::Storage(format!("read vault keyfile: {e}")))?;
    let trimmed = raw.trim();
    if trimmed.len() < MIN_KEYFILE_SECRET_LEN {
        return Err(DomainError::Storage(
            "vault keyfile is shorter than 32 bytes".to_string(),
        ));
    }
    Ok(TokenVault::from_optional_secret(Some(trimmed)))
}

#[cfg(unix)]
fn enforce_unix_mode(path: &Path, mode: u32) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| DomainError::Storage(format!("chmod vault key path: {e}")))
}

#[cfg(not(unix))]
fn enforce_unix_mode(_path: &Path, _mode: u32) -> Result<(), DomainError> {
    Ok(())
}
