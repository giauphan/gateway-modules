//! Infrastructure Adapter: OS process execution with enforced timeouts and workspace scanning.

use crate::domain::{CommandOutput, DomainError};
use crate::ports::CommandRunner;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Production [`CommandRunner`] backed by `std::process::Command`.
#[derive(Debug, Default)]
pub struct SystemCommandRunner;

impl SystemCommandRunner {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// Builds an augmented `PATH` value that includes standard user developer tool directories
/// (`$HOME/.cargo/bin`, `$HOME/.local/bin`, `$HOME/go/bin`, `/usr/local/cargo/bin`,
/// `/usr/local/go/bin`) when running under minimal `systemd` environments where `PATH`
/// only contains `/usr/bin:/bin`.
#[must_use]
pub fn build_augmented_dev_path(
    existing_path: Option<&OsStr>,
    home_dir: Option<&Path>,
) -> OsString {
    let mut dirs: Vec<PathBuf> = existing_path
        .map(std::env::split_paths)
        .into_iter()
        .flatten()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();

    let mut extra_candidates = Vec::new();
    if let Some(home) = home_dir {
        extra_candidates.push(home.join(".cargo").join("bin"));
        extra_candidates.push(home.join(".local").join("bin"));
        extra_candidates.push(home.join("go").join("bin"));
    }
    extra_candidates.push(PathBuf::from("/usr/local/cargo/bin"));
    extra_candidates.push(PathBuf::from("/usr/local/go/bin"));
    extra_candidates.push(PathBuf::from("/usr/local/bin"));
    extra_candidates.push(PathBuf::from("/usr/bin"));
    extra_candidates.push(PathBuf::from("/bin"));

    for candidate in extra_candidates {
        if !dirs.iter().any(|existing| existing == &candidate) && candidate.is_dir() {
            dirs.push(candidate);
        }
    }

    std::env::join_paths(dirs).unwrap_or_else(|_| existing_path.unwrap_or_default().to_os_string())
}

/// Resolves a bare binary name (such as `"cargo"` or `"rustc"`) against `search_path` so
/// `std::process::Command` finds user-installed toolchains even when the parent daemon's
/// own `PATH` omitted `~/.cargo/bin` or `~/.local/bin`.
#[must_use]
pub fn resolve_program_in_path(program: &str, search_path: &OsStr) -> PathBuf {
    let prog_path = Path::new(program);
    if prog_path.components().count() > 1 {
        return prog_path.to_path_buf();
    }
    for dir in std::env::split_paths(search_path) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return candidate;
        }
    }
    prog_path.to_path_buf()
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

impl CommandRunner for SystemCommandRunner {
    fn run_short_cmd(&self, program: &str, args: &[&str], cwd: &Path, timeout_sec: u64) -> String {
        let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        match spawn_with_timeout(program, &owned_args, cwd, timeout_sec, false) {
            Ok(out) if out.timed_out => format!("(timed out after {timeout_sec}s)"),
            Ok(out) => {
                let stdout = out.stdout.trim();
                let stderr = out.stderr.trim();
                if !stdout.is_empty() {
                    stdout.to_string()
                } else if !stderr.is_empty() {
                    stderr.to_string()
                } else {
                    format!("(exit {})", out.exit_code)
                }
            }
            Err(SpawnError::NotFound) => format!("(binary not found: {program})"),
            Err(SpawnError::Other(msg)) => format!("(error: {msg})"),
        }
    }

    fn run_agy(
        &self,
        program: &str,
        args: &[String],
        cwd: &Path,
        timeout_sec: u64,
    ) -> Result<CommandOutput, DomainError> {
        spawn_with_timeout(program, args, cwd, timeout_sec, true).map_err(|err| match err {
            SpawnError::NotFound => DomainError::Execution(format!(
                "Cannot find agy binary at '{program}'. Set AGY_BIN env var to full path."
            )),
            SpawnError::Other(msg) => DomainError::Execution(msg),
        })
    }

    fn run_allowed_cmd(
        &self,
        program: &str,
        args: &[String],
        cwd: &Path,
        timeout_sec: u64,
    ) -> Result<CommandOutput, DomainError> {
        spawn_with_timeout(program, args, cwd, timeout_sec, true).map_err(|err| match err {
            SpawnError::NotFound => {
                DomainError::Execution(format!("Binary '{program}' not found in PATH"))
            }
            SpawnError::Other(msg) => DomainError::Execution(msg),
        })
    }

    fn list_top_dirs(&self, root: &Path, limit: usize) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(root) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.') {
                names.push(name);
            }
        }
        names.sort();
        names.truncate(limit);
        names
    }

    fn is_git_repo(&self, workdir: &Path) -> bool {
        workdir.join(".git").exists()
    }
}

enum SpawnError {
    NotFound,
    Other(String),
}

fn spawn_with_timeout(
    program: &str,
    args: &[String],
    cwd: &Path,
    timeout_sec: u64,
    set_dumb_term: bool,
) -> Result<CommandOutput, SpawnError> {
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    let existing_path = std::env::var_os("PATH");
    let augmented_path = build_augmented_dev_path(existing_path.as_deref(), home_dir.as_deref());
    let resolved_program = resolve_program_in_path(program, &augmented_path);

    let mut cmd = Command::new(&resolved_program);
    cmd.args(args)
        .current_dir(cwd)
        .env("PATH", &augmented_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if set_dumb_term && std::env::var_os("TERM").is_none() {
        cmd.env("TERM", "dumb");
    }

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SpawnError::NotFound
        } else {
            SpawnError::Other(format!("Failed to spawn '{program}': {e}"))
        }
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || read_pipe_to_string(stdout_pipe));
    let stderr_handle = thread::spawn(move || read_pipe_to_string(stderr_pipe));

    let deadline = Instant::now() + Duration::from_secs(timeout_sec.max(1));
    let mut timed_out = false;
    let mut exit_code = -1;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code().unwrap_or(-1);
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    if let Err(e) = child.kill() {
                        eprintln!("[mcp-connect-gemini-web] child kill error: {e}");
                    }
                    if let Err(e) = child.wait() {
                        eprintln!("[mcp-connect-gemini-web] child wait error: {e}");
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(SpawnError::Other(format!("Failed waiting for child: {e}")));
            }
        }
    }

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    Ok(CommandOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
    })
}

fn read_pipe_to_string<R: Read>(pipe: Option<R>) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    if let Err(e) = reader.read_to_end(&mut buf) {
        eprintln!("[mcp-connect-gemini-web] pipe read error: {e}");
    }
    String::from_utf8_lossy(&buf).into_owned()
}
