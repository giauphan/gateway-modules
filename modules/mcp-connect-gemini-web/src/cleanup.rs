//! Safe workspace cleanup, temp artifact pruning, and atomic binary swap (`agy_cleanup`).
//!
//! Enforces defense-in-depth fail-closed guards:
//! - Only files/temp dirs inside `ALLOWED_ROOT` or `/tmp` (with safe temp prefix) may be removed.
//! - Rejects symlinks, protected segments/dotfiles, sensitive extensions (`.db`, `.pem`, `.key`, `.env`),
//!   git repository roots, directories > 500 entries, and ANY git-tracked files.
//! - `atomic_install_binary` validates both `src` and `dst` against all protected path rules and symlinks,
//!   and uses staged `rename()` to avoid `ETXTBSY` (`Text file busy`).

use crate::domain::{BridgeConfig, DomainError};
use crate::ports::CommandRunner;
use serde::Serialize;
use serde_json::{Map, Value};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub const MAX_REMOVE_PATHS: usize = 50;
pub const MAX_REMOVE_DIR_ENTRIES: usize = 500;

const BLOCKED_SEGMENTS: [&str; 17] = [
    ".git",
    ".ssh",
    ".aws",
    ".gemini",
    ".cloudflared",
    "agy-mcp-bridge",
    ".bashrc",
    ".profile",
    ".zshrc",
    ".bash_profile",
    "secret.key",
    "cert.pem",
    "config.json",
    ".env",
    "Cargo.toml",
    "Cargo.lock",
    "module.json",
];

const BLOCKED_EXTENSIONS: [&str; 5] = ["pem", "key", "db", "sqlite", "sqlite3"];

const SAFE_TMP_PREFIXES: [&str; 8] = [
    "wt-",
    "test_",
    "muse_smoke_",
    "mcp_connect_gemini_web_test_",
    "release_notes_",
    ".release_notes_",
    "tmp_",
    "agy_",
];

#[derive(Debug, Clone, Serialize)]
pub struct CleanupActionEntry {
    pub action: String,
    pub target: String,
    pub status: String,
    pub bytes_freed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanupReport {
    pub workdir: String,
    pub dry_run: bool,
    pub total_bytes_freed: u64,
    pub reload_scheduled: bool,
    pub actions: Vec<CleanupActionEntry>,
}

/// Validates and executes a safe cleanup/maintenance request.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if any path violates safety boundaries,
/// or [`DomainError::Execution`] on I/O failure.
pub fn execute_cleanup<R: CommandRunner>(
    cfg: &BridgeConfig,
    runner: &R,
    arguments: &Map<String, Value>,
) -> Result<CleanupReport, DomainError> {
    let workdir = cfg.resolve_workdir(arguments.get("workdir").and_then(Value::as_str))?;
    let dry_run = arguments
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let clean_tmp = arguments
        .get("clean_tmp_artifacts")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let prune_worktrees = arguments
        .get("prune_worktrees")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cargo_clean = arguments
        .get("cargo_clean")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reload_bridge = arguments
        .get("reload_bridge")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let canonical_root =
        fs::canonicalize(&cfg.allowed_root).unwrap_or_else(|_| cfg.allowed_root.clone());
    let canonical_tmp = fs::canonicalize("/tmp").unwrap_or_else(|_| PathBuf::from("/tmp"));

    let remove_targets =
        parse_remove_targets(arguments, runner, &workdir, &canonical_root, &canonical_tmp)?;
    let install_pair = parse_atomic_install(arguments, &workdir, &canonical_root)?;

    let mut actions = Vec::new();
    let mut total_bytes_freed = 0u64;

    for target in remove_targets {
        let entry = apply_remove_target(&target, dry_run)?;
        total_bytes_freed = total_bytes_freed.saturating_add(entry.bytes_freed);
        actions.push(entry);
    }

    if clean_tmp {
        for entry in apply_clean_tmp(&canonical_tmp, dry_run)? {
            total_bytes_freed = total_bytes_freed.saturating_add(entry.bytes_freed);
            actions.push(entry);
        }
    }

    if prune_worktrees {
        actions.push(apply_prune_worktrees(runner, &workdir, dry_run));
    }

    if cargo_clean {
        actions.push(apply_cargo_clean(runner, &workdir, dry_run));
    }

    if let Some((src, dst)) = install_pair {
        actions.push(apply_atomic_install(&src, &dst, dry_run)?);
    }

    let reload_scheduled = reload_bridge && !dry_run;
    if reload_bridge {
        actions.push(CleanupActionEntry {
            action: "reload_bridge".to_string(),
            target: "mcp-connect-gemini-web".to_string(),
            status: if dry_run {
                "would_reload".to_string()
            } else {
                "scheduled_exit_500ms".to_string()
            },
            bytes_freed: 0,
        });
    }

    Ok(CleanupReport {
        workdir: workdir.display().to_string(),
        dry_run,
        total_bytes_freed,
        reload_scheduled,
        actions,
    })
}

fn parse_remove_targets<R: CommandRunner>(
    arguments: &Map<String, Value>,
    runner: &R,
    workdir: &Path,
    canonical_root: &Path,
    canonical_tmp: &Path,
) -> Result<Vec<PathBuf>, DomainError> {
    let Some(raw_arr) = arguments.get("remove_paths").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if raw_arr.len() > MAX_REMOVE_PATHS {
        return Err(DomainError::InvalidParam(format!(
            "'remove_paths' exceeds maximum of {MAX_REMOVE_PATHS} items"
        )));
    }

    let mut out = Vec::with_capacity(raw_arr.len());
    for (idx, val) in raw_arr.iter().enumerate() {
        let Some(raw) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(DomainError::InvalidParam(format!(
                "remove_paths[{idx}] must be a non-empty path string"
            )));
        };
        let resolved =
            resolve_safe_cleanup_path(raw, runner, workdir, canonical_root, canonical_tmp)?;
        out.push(resolved);
    }
    Ok(out)
}

fn check_blocked_components(raw: &str, path: &Path) -> Result<(), DomainError> {
    if raw.contains('\0') {
        return Err(DomainError::InvalidParam(
            "Path must not contain NUL bytes".to_string(),
        ));
    }
    if Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(DomainError::InvalidParam(format!(
            "Path '{raw}' must not contain '..'"
        )));
    }

    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            let lower = s.to_ascii_lowercase();
            if BLOCKED_SEGMENTS.iter().any(|b| s.eq_ignore_ascii_case(b))
                || lower.starts_with(".env.")
                || lower.starts_with("id_rsa")
                || lower.starts_with("id_ed25519")
            {
                return Err(DomainError::InvalidParam(format!(
                    "Path '{raw}' targets protected segment '{s}'"
                )));
            }
        }
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if BLOCKED_EXTENSIONS
            .iter()
            .any(|b| ext.eq_ignore_ascii_case(b))
        {
            return Err(DomainError::InvalidParam(format!(
                "Path '{raw}' has protected extension '.{ext}'"
            )));
        }
    }

    Ok(())
}

fn resolve_safe_cleanup_path<R: CommandRunner>(
    raw: &str,
    runner: &R,
    workdir: &Path,
    canonical_root: &Path,
    canonical_tmp: &Path,
) -> Result<PathBuf, DomainError> {
    let candidate = resolve_in_workdir(raw, workdir);
    check_blocked_components(raw, &candidate)?;

    if let Ok(meta) = fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(DomainError::InvalidParam(format!(
                "Refusing to remove symlink '{raw}'"
            )));
        }
    } else {
        let in_root = candidate.starts_with(canonical_root);
        let in_tmp = candidate.starts_with(canonical_tmp);
        if in_tmp && !in_root {
            validate_tmp_prefix(&candidate, canonical_tmp, raw)?;
            return Ok(candidate);
        }
        if in_root {
            return Ok(candidate);
        }
        return Err(DomainError::InvalidParam(format!(
            "Cleanup path '{raw}' is outside ALLOWED_ROOT and /tmp"
        )));
    }

    let canon = fs::canonicalize(&candidate)
        .map_err(|e| DomainError::InvalidParam(format!("Cannot canonicalize '{raw}': {e}")))?;

    if canon == canonical_root || canon == canonical_tmp || canon == Path::new("/") {
        return Err(DomainError::InvalidParam(format!(
            "Refusing to delete root directory '{}'",
            canon.display()
        )));
    }

    let in_tmp = canon.starts_with(canonical_tmp);
    let in_root = canon.starts_with(canonical_root);
    if !in_root && !in_tmp {
        return Err(DomainError::InvalidParam(format!(
            "Cleanup path '{raw}' escapes ALLOWED_ROOT and /tmp"
        )));
    }

    if in_tmp && !in_root {
        validate_tmp_prefix(&canon, canonical_tmp, raw)?;
    }

    if canon.is_dir() {
        if canon.join(".git").exists() {
            return Err(DomainError::InvalidParam(format!(
                "Refusing to delete git repository root '{}'",
                canon.display()
            )));
        }
        let count = count_dir_entries_bounded(&canon, MAX_REMOVE_DIR_ENTRIES + 1);
        if count > MAX_REMOVE_DIR_ENTRIES {
            return Err(DomainError::InvalidParam(format!(
                "Directory '{}' exceeds {MAX_REMOVE_DIR_ENTRIES} entries safety limit (use cargo_clean for target/)",
                canon.display()
            )));
        }
    }

    if let Some(repo_root) = find_enclosing_git_repo(&canon, canonical_root) {
        ensure_not_git_tracked(runner, &repo_root, &canon, raw)?;
    }

    Ok(canon)
}

fn validate_tmp_prefix(canon: &Path, canonical_tmp: &Path, raw: &str) -> Result<(), DomainError> {
    let rel = canon.strip_prefix(canonical_tmp).map_err(|_| {
        DomainError::InvalidParam(format!("Cleanup path '{raw}' is not inside /tmp"))
    })?;
    let first_seg = rel
        .components()
        .next()
        .and_then(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .unwrap_or_default();
    if !SAFE_TMP_PREFIXES.iter().any(|p| first_seg.starts_with(p)) {
        return Err(DomainError::InvalidParam(format!(
            "/tmp cleanup target '{raw}' must start with an approved temp prefix ({})",
            SAFE_TMP_PREFIXES.join(", ")
        )));
    }
    Ok(())
}

fn find_enclosing_git_repo(path: &Path, stop_at: &Path) -> Option<PathBuf> {
    let mut cur = if path.is_dir() { path } else { path.parent()? };
    loop {
        if cur.join(".git").exists() {
            return Some(cur.to_path_buf());
        }
        if cur == stop_at {
            return None;
        }
        cur = cur.parent()?;
    }
}

fn ensure_not_git_tracked<R: CommandRunner>(
    runner: &R,
    repo_root: &Path,
    target: &Path,
    raw: &str,
) -> Result<(), DomainError> {
    let rel = target.strip_prefix(repo_root).unwrap_or(target);
    let rel_str = rel.to_string_lossy();
    let out = runner.run_short_cmd("git", &["ls-files", "--", &rel_str], repo_root, 10);
    let trimmed = out.trim();
    if !trimmed.is_empty() && !trimmed.starts_with("(exit 0)") {
        return Err(DomainError::InvalidParam(format!(
            "Refusing to remove git-tracked path '{raw}' (only untracked/temp files may be cleaned)"
        )));
    }
    Ok(())
}

fn apply_remove_target(target: &Path, dry_run: bool) -> Result<CleanupActionEntry, DomainError> {
    if !target.exists() {
        return Ok(CleanupActionEntry {
            action: "remove".to_string(),
            target: target.display().to_string(),
            status: "not_found".to_string(),
            bytes_freed: 0,
        });
    }

    let bytes = compute_path_bytes(target);
    if !dry_run {
        if target.is_dir() {
            fs::remove_dir_all(target).map_err(|e| {
                DomainError::Execution(format!(
                    "Failed to remove directory '{}': {e}",
                    target.display()
                ))
            })?;
        } else {
            fs::remove_file(target).map_err(|e| {
                DomainError::Execution(format!("Failed to remove file '{}': {e}", target.display()))
            })?;
        }
    }

    Ok(CleanupActionEntry {
        action: "remove".to_string(),
        target: target.display().to_string(),
        status: if dry_run {
            "would_remove".to_string()
        } else {
            "removed".to_string()
        },
        bytes_freed: bytes,
    })
}

fn apply_clean_tmp(
    canonical_tmp: &Path,
    dry_run: bool,
) -> Result<Vec<CleanupActionEntry>, DomainError> {
    let Ok(entries) = fs::read_dir(canonical_tmp) else {
        return Ok(Vec::new());
    };
    let mut results = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !SAFE_TMP_PREFIXES.iter().any(|p| name.starts_with(p)) {
            continue;
        }
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            continue;
        }
        results.push(apply_remove_target(&path, dry_run)?);
    }
    Ok(results)
}

fn apply_prune_worktrees<R: CommandRunner>(
    runner: &R,
    workdir: &Path,
    dry_run: bool,
) -> CleanupActionEntry {
    let status = if dry_run {
        "would_prune_worktrees".to_string()
    } else if runner.is_git_repo(workdir) {
        let out = runner.run_short_cmd("git", &["worktree", "prune", "-v"], workdir, 15);
        format!("pruned: {out}")
    } else {
        "skipped_not_git_repo".to_string()
    };

    CleanupActionEntry {
        action: "prune_worktrees".to_string(),
        target: workdir.display().to_string(),
        status,
        bytes_freed: 0,
    }
}

fn apply_cargo_clean<R: CommandRunner>(
    runner: &R,
    workdir: &Path,
    dry_run: bool,
) -> CleanupActionEntry {
    let target_dir = workdir.join("target");
    if !workdir.join("Cargo.toml").is_file() {
        return CleanupActionEntry {
            action: "cargo_clean".to_string(),
            target: workdir.display().to_string(),
            status: "skipped_no_cargo_toml".to_string(),
            bytes_freed: 0,
        };
    }

    let bytes = if target_dir.is_dir() {
        compute_path_bytes(&target_dir)
    } else {
        0
    };
    let status = if dry_run {
        "would_cargo_clean".to_string()
    } else {
        let out = runner.run_short_cmd("cargo", &["clean"], workdir, 60);
        format!("cleaned: {out}")
    };

    CleanupActionEntry {
        action: "cargo_clean".to_string(),
        target: target_dir.display().to_string(),
        status,
        bytes_freed: bytes,
    }
}

fn parse_atomic_install(
    arguments: &Map<String, Value>,
    workdir: &Path,
    canonical_root: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, DomainError> {
    let Some(obj) = arguments
        .get("atomic_install_binary")
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };
    let raw_src = obj.get("src").and_then(Value::as_str).map_or("", str::trim);
    let raw_dst = obj.get("dst").and_then(Value::as_str).map_or("", str::trim);
    if raw_src.is_empty() || raw_dst.is_empty() {
        return Err(DomainError::InvalidParam(
            "atomic_install_binary requires non-empty 'src' and 'dst' paths".to_string(),
        ));
    }

    let src_candidate = resolve_in_workdir(raw_src, workdir);
    let dst_candidate = resolve_in_workdir(raw_dst, workdir);
    check_blocked_components(raw_src, &src_candidate)?;
    check_blocked_components(raw_dst, &dst_candidate)?;

    if fs::symlink_metadata(&src_candidate).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(DomainError::InvalidParam(
            "atomic_install_binary.src must not be a symlink".to_string(),
        ));
    }
    if fs::symlink_metadata(&dst_candidate).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(DomainError::InvalidParam(
            "atomic_install_binary.dst must not be a symlink".to_string(),
        ));
    }

    let src = fs::canonicalize(&src_candidate).map_err(|e| {
        DomainError::InvalidParam(format!(
            "atomic_install_binary.src '{}' not found: {e}",
            src_candidate.display()
        ))
    })?;
    if !src.starts_with(canonical_root) || !src.is_file() {
        return Err(DomainError::InvalidParam(format!(
            "atomic_install_binary.src '{}' must be a file inside ALLOWED_ROOT",
            src.display()
        )));
    }

    let Some(dst_parent) = dst_candidate.parent() else {
        return Err(DomainError::InvalidParam(
            "atomic_install_binary.dst must have a parent directory".to_string(),
        ));
    };
    let canon_parent = fs::canonicalize(dst_parent).map_err(|e| {
        DomainError::InvalidParam(format!(
            "atomic_install_binary.dst parent '{}' not found: {e}",
            dst_parent.display()
        ))
    })?;
    if !canon_parent.starts_with(canonical_root) {
        return Err(DomainError::InvalidParam(format!(
            "atomic_install_binary.dst '{}' escapes ALLOWED_ROOT",
            dst_candidate.display()
        )));
    }
    let Some(file_name) = dst_candidate.file_name() else {
        return Err(DomainError::InvalidParam(
            "atomic_install_binary.dst must include a filename".to_string(),
        ));
    };

    Ok(Some((src, canon_parent.join(file_name))))
}

fn apply_atomic_install(
    src: &Path,
    dst: &Path,
    dry_run: bool,
) -> Result<CleanupActionEntry, DomainError> {
    if dry_run {
        return Ok(CleanupActionEntry {
            action: "atomic_install_binary".to_string(),
            target: format!("{} -> {}", src.display(), dst.display()),
            status: "would_install".to_string(),
            bytes_freed: 0,
        });
    }

    let stage = dst.with_extension(format!("stage.{}", std::process::id()));
    fs::copy(src, &stage).map_err(|e| {
        DomainError::Execution(format!(
            "Failed to stage binary '{}' -> '{}': {e}",
            src.display(),
            stage.display()
        ))
    })?;

    #[cfg(unix)]
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).map_err(|e| {
        let _ = fs::remove_file(&stage);
        DomainError::Execution(format!("Failed to chmod staged binary: {e}"))
    })?;

    // Atomic rename unlinks old inode cleanly without ETXTBSY ("Text file busy")
    fs::rename(&stage, dst).map_err(|e| {
        let _ = fs::remove_file(&stage);
        DomainError::Execution(format!(
            "Failed to atomically rename '{}' -> '{}': {e}",
            stage.display(),
            dst.display()
        ))
    })?;

    Ok(CleanupActionEntry {
        action: "atomic_install_binary".to_string(),
        target: format!("{} -> {}", src.display(), dst.display()),
        status: "installed_atomically".to_string(),
        bytes_freed: 0,
    })
}

fn resolve_in_workdir(raw: &str, workdir: &Path) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        workdir.join(p)
    }
}

fn count_dir_entries_bounded(path: &Path, limit: usize) -> usize {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0usize;
    for entry in entries.flatten() {
        total = total.saturating_add(1);
        if total >= limit {
            return total;
        }
        let p = entry.path();
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
            total =
                total.saturating_add(count_dir_entries_bounded(&p, limit.saturating_sub(total)));
            if total >= limit {
                return total;
            }
        }
    }
    total
}

fn compute_path_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        total = total.saturating_add(compute_path_bytes(&entry.path()));
    }
    total
}
