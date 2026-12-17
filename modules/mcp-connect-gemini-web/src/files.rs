//! Safe batch file writer for `agy_write_files` MCP tool.
//!
//! Validates all target paths against `ALLOWED_ROOT` and blocked sensitive directories
//! before writing any bytes to disk (fail-closed, all-or-nothing pre-validation).

use crate::domain::{is_protected_path_segment, BridgeConfig, DomainError, MAX_HTTP_BODY_BYTES};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::Serialize;
use serde_json::{Map, Value};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub const MAX_FILES_PER_BATCH: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileEncoding {
    Utf8,
    Base64,
}

#[derive(Debug, Clone)]
pub struct FileWriteSpec {
    pub rel_path: PathBuf,
    pub bytes: Vec<u8>,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WrittenFileSummary {
    pub path: String,
    pub bytes: usize,
    pub created: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriteFilesReport {
    pub workdir: String,
    pub dry_run: bool,
    pub files_written: usize,
    pub total_bytes: usize,
    pub files: Vec<WrittenFileSummary>,
}

/// Validates a relative file path inside a workspace, rejecting traversal, absolute paths,
/// NUL bytes, and sensitive dotfiles/directories.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if the path violates boundary rules.
pub fn validate_relative_file_path(raw: &str) -> Result<PathBuf, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(DomainError::InvalidParam(
            "File 'path' must be a non-empty relative path".to_string(),
        ));
    }

    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        return Err(DomainError::InvalidParam(format!(
            "File path '{trimmed}' must be relative to workdir"
        )));
    }

    let mut clean = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                if is_protected_path_segment(&seg_str, false) {
                    return Err(DomainError::InvalidParam(format!(
                        "File path '{trimmed}' targets a protected segment '{seg_str}'"
                    )));
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DomainError::InvalidParam(format!(
                    "File path '{trimmed}' contains disallowed traversal or root component"
                )));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(DomainError::InvalidParam(format!(
            "File path '{trimmed}' resolves to an empty path"
        )));
    }

    Ok(clean)
}

/// Resolves the target workspace directory, optionally creating it inside `ALLOWED_ROOT`
/// when `create_workdir` is true.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if the path escapes `ALLOWED_ROOT` or cannot be created.
pub fn resolve_write_workdir(
    cfg: &BridgeConfig,
    raw_workdir: Option<&str>,
    create_workdir: bool,
    dry_run: bool,
) -> Result<PathBuf, DomainError> {
    if !create_workdir {
        return cfg.resolve_workdir(raw_workdir);
    }

    let canonical_root =
        fs::canonicalize(&cfg.allowed_root).unwrap_or_else(|_| cfg.allowed_root.clone());

    let candidate = match raw_workdir.map(str::trim).filter(|s| !s.is_empty()) {
        None => cfg.default_workdir.clone(),
        Some(raw) => {
            if raw.contains('\0') {
                return Err(DomainError::InvalidParam(
                    "workdir contains NUL byte".to_string(),
                ));
            }
            let p = Path::new(raw);
            if p.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(DomainError::InvalidParam(format!(
                    "workdir '{raw}' cannot contain '..' when create_workdir=true"
                )));
            }
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                canonical_root.join(p)
            }
        }
    };

    ensure_within_canonical_root(&candidate, &canonical_root)?;

    if !candidate.exists() && !dry_run {
        fs::create_dir_all(&candidate).map_err(|e| {
            DomainError::Execution(format!(
                "Failed to create workdir '{}': {e}",
                candidate.display()
            ))
        })?;
    }

    if candidate.exists() {
        let canon = fs::canonicalize(&candidate).map_err(|e| {
            DomainError::InvalidParam(format!(
                "Failed to canonicalize workdir '{}': {e}",
                candidate.display()
            ))
        })?;
        if !canon.starts_with(&canonical_root) || !canon.is_dir() {
            return Err(DomainError::InvalidParam(format!(
                "workdir '{}' is outside ALLOWED_ROOT or not a directory",
                canon.display()
            )));
        }
        Ok(canon)
    } else {
        Ok(candidate)
    }
}

/// Parses and executes an `agy_write_files` tool call.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] for invalid inputs/paths or [`DomainError::Execution`] on I/O error.
pub fn execute_write_files(
    cfg: &BridgeConfig,
    arguments: &Map<String, Value>,
) -> Result<WriteFilesReport, DomainError> {
    let raw_workdir = arguments.get("workdir").and_then(Value::as_str);
    let create_workdir = arguments
        .get("create_workdir")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = arguments
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let Some(raw_files) = arguments.get("files").and_then(Value::as_array) else {
        return Err(DomainError::InvalidParam(
            "'files' must be a non-empty array of {path, content} objects".to_string(),
        ));
    };

    if raw_files.is_empty() {
        return Err(DomainError::InvalidParam(
            "'files' array must contain at least one file".to_string(),
        ));
    }
    if raw_files.len() > MAX_FILES_PER_BATCH {
        return Err(DomainError::InvalidParam(format!(
            "'files' exceeds maximum of {MAX_FILES_PER_BATCH} files per call"
        )));
    }

    let specs = parse_file_specs(raw_files)?;
    let workdir = resolve_write_workdir(cfg, raw_workdir, create_workdir, dry_run)?;
    let canonical_root =
        fs::canonicalize(&cfg.allowed_root).unwrap_or_else(|_| cfg.allowed_root.clone());

    for spec in &specs {
        let dest = workdir.join(&spec.rel_path);
        ensure_no_symlink_components(&dest, &workdir)?;
        ensure_within_canonical_root(&dest, &canonical_root)?;
    }

    let mut total_bytes = 0usize;
    let mut summaries = Vec::with_capacity(specs.len());

    for spec in &specs {
        let dest = workdir.join(&spec.rel_path);
        let existed = dest.exists();
        if !dry_run {
            write_single_file(&dest, &spec.bytes, spec.executable)?;
        }
        total_bytes = total_bytes.saturating_add(spec.bytes.len());
        summaries.push(WrittenFileSummary {
            path: spec.rel_path.display().to_string(),
            bytes: spec.bytes.len(),
            created: !existed,
        });
    }

    Ok(WriteFilesReport {
        workdir: workdir.display().to_string(),
        dry_run,
        files_written: summaries.len(),
        total_bytes,
        files: summaries,
    })
}

fn parse_file_specs(raw_files: &[Value]) -> Result<Vec<FileWriteSpec>, DomainError> {
    let mut specs = Vec::with_capacity(raw_files.len());
    let mut total_decoded_bytes = 0usize;

    for (idx, item) in raw_files.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(DomainError::InvalidParam(format!(
                "files[{idx}] must be an object with 'path' and 'content'"
            )));
        };
        let raw_path = obj.get("path").and_then(Value::as_str).unwrap_or("");
        let rel_path = validate_relative_file_path(raw_path)?;

        let Some(raw_content) = obj.get("content").and_then(Value::as_str) else {
            return Err(DomainError::InvalidParam(format!(
                "files[{idx}].content must be a string"
            )));
        };

        let encoding = match obj
            .get("encoding")
            .and_then(Value::as_str)
            .map_or("utf8", str::trim)
            .to_ascii_lowercase()
            .as_str()
        {
            "utf8" | "utf-8" | "text" => FileEncoding::Utf8,
            "base64" => FileEncoding::Base64,
            other => {
                return Err(DomainError::InvalidParam(format!(
                    "files[{idx}].encoding '{other}' is invalid (expected 'utf8' or 'base64')"
                )));
            }
        };

        let bytes = match encoding {
            FileEncoding::Utf8 => raw_content.as_bytes().to_vec(),
            FileEncoding::Base64 => BASE64_STANDARD.decode(raw_content.trim()).map_err(|e| {
                DomainError::InvalidParam(format!("files[{idx}] invalid base64 content: {e}"))
            })?,
        };

        total_decoded_bytes = total_decoded_bytes.saturating_add(bytes.len());
        if total_decoded_bytes > MAX_HTTP_BODY_BYTES {
            return Err(DomainError::InvalidParam(format!(
                "Total decoded file bytes exceed {MAX_HTTP_BODY_BYTES} byte limit"
            )));
        }

        let executable = obj
            .get("executable")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        specs.push(FileWriteSpec {
            rel_path,
            bytes,
            executable,
        });
    }

    Ok(specs)
}

fn ensure_no_symlink_components(dest: &Path, workdir: &Path) -> Result<(), DomainError> {
    let mut cur = workdir.to_path_buf();
    if let Ok(rel) = dest.strip_prefix(workdir) {
        for comp in rel.components() {
            cur.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(DomainError::InvalidParam(format!(
                        "Refusing to write through symlink '{}'",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn ensure_within_canonical_root(path: &Path, canonical_root: &Path) -> Result<(), DomainError> {
    let mut probe = path;
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            return Err(DomainError::InvalidParam(format!(
                "Path '{}' has no accessible ancestor inside ALLOWED_ROOT",
                path.display()
            )));
        };
        probe = parent;
    }

    let canon_ancestor = fs::canonicalize(probe).map_err(|e| {
        DomainError::InvalidParam(format!(
            "Cannot canonicalize ancestor '{}': {e}",
            probe.display()
        ))
    })?;

    if !canon_ancestor.starts_with(canonical_root) {
        return Err(DomainError::InvalidParam(format!(
            "Target path '{}' escapes ALLOWED_ROOT ({})",
            path.display(),
            canonical_root.display()
        )));
    }
    Ok(())
}

fn write_single_file(dest: &Path, bytes: &[u8], executable: bool) -> Result<(), DomainError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            DomainError::Execution(format!(
                "Failed to create directory '{}': {e}",
                parent.display()
            ))
        })?;
    }
    fs::write(dest, bytes).map_err(|e| {
        DomainError::Execution(format!("Failed to write file '{}': {e}", dest.display()))
    })?;

    #[cfg(unix)]
    if executable {
        fs::set_permissions(dest, fs::Permissions::from_mode(0o700)).map_err(|e| {
            DomainError::Execution(format!("Failed to chmod u+x '{}': {e}", dest.display()))
        })?;
    }
    #[cfg(not(unix))]
    let _ = executable;

    Ok(())
}
