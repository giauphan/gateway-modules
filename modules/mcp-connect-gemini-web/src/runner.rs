//! Infrastructure Adapter: OS process execution with enforced timeouts and workspace scanning.

use crate::domain::{CommandOutput, DomainError};
use crate::ports::CommandRunner;
use std::io::Read;
use std::path::Path;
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
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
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
