//! Outbound Ports: Abstract process execution and workspace inspection boundaries.

use crate::domain::{CommandOutput, DomainError};
use std::path::Path;

/// Outbound port for executing local CLI commands (`agy`, `git`) and inspecting workspaces.
pub trait CommandRunner: Send + Sync {
    /// Executes a short diagnostic command and returns trimmed stdout, stderr, or exit marker.
    fn run_short_cmd(&self, program: &str, args: &[&str], cwd: &Path, timeout_sec: u64) -> String;

    /// Executes `agy` headlessly with `TERM=dumb` and a hard timeout.
    ///
    /// # Errors
    /// Returns [`DomainError::Execution`] if the binary cannot be spawned.
    fn run_agy(
        &self,
        program: &str,
        args: &[String],
        cwd: &Path,
        timeout_sec: u64,
    ) -> Result<CommandOutput, DomainError>;

    /// Executes an allowlist-approved command directly (no shell) in `cwd` with a hard timeout.
    ///
    /// # Errors
    /// Returns [`DomainError::Execution`] if the binary cannot be spawned.
    fn run_allowed_cmd(
        &self,
        program: &str,
        args: &[String],
        cwd: &Path,
        timeout_sec: u64,
    ) -> Result<CommandOutput, DomainError>;

    /// Lists up to `limit` sorted non-hidden subdirectory names under `root`.
    fn list_top_dirs(&self, root: &Path, limit: usize) -> Vec<String>;

    /// Returns true if `workdir` contains a `.git` entry.
    fn is_git_repo(&self, workdir: &Path) -> bool;
}
