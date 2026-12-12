//! Bounded Subprocess Runner with Deadline-Aware Pipe Draining & Process Kill Reaper (`BUG-4`).
//!
//! Ensures external `google-colab-cli` (`colab`) invocations can never hang waiting for
//! interactive prompts, stalled sockets, or descendants holding open pipe descriptors.

use crate::domain::DomainError;
use std::io::Read;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_COLAB_HELP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_COLAB_NEW_TIMEOUT: Duration = Duration::from_secs(90);
pub const DEFAULT_COLAB_EXEC_TIMEOUT: Duration = Duration::from_secs(45);
pub const DEFAULT_COLAB_SESSIONS_TIMEOUT: Duration = Duration::from_secs(45);

const MAX_CAPTURED_PIPE_BYTES: usize = 4 * 1024 * 1024;
const PIPE_CHUNK_BYTES: usize = 16 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const PIPE_GRACE_AFTER_EXIT: Duration = Duration::from_millis(100);
const REAP_GRACE_AFTER_KILL: Duration = Duration::from_millis(100);
const REAP_POLL_INTERVAL: Duration = Duration::from_millis(10);

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut reader) = pipe {
            let mut chunk = [0u8; PIPE_CHUNK_BYTES];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = MAX_CAPTURED_PIPE_BYTES.saturating_sub(buf.len());
                        if remaining > 0 {
                            let take = n.min(remaining);
                            buf.extend_from_slice(&chunk[..take]);
                        }
                        // Keep draining excess bytes until EOF so the child does not fail with SIGPIPE.
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        eprintln!("colab-cron: warning: subprocess pipe read error: {e}");
                        break;
                    }
                }
            }
        }
        if let Err(e) = tx.send(buf) {
            eprintln!("colab-cron: warning: subprocess pipe channel closed before drain: {e}");
        }
    });
    rx
}

fn recv_pipe_before(rx: &mpsc::Receiver<Vec<u8>>, deadline: Instant) -> Vec<u8> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return rx.try_recv().unwrap_or_default();
    }
    rx.recv_timeout(remaining).unwrap_or_default()
}

/// Requests child termination and waits up to `REAP_GRACE_AFTER_KILL` for exit without blocking
/// the caller indefinitely; if the child is still alive, hands reaping off to a background thread.
fn terminate_and_reap_bounded(mut child: Child, label: &str) -> bool {
    if let Err(e) = child.kill() {
        eprintln!("colab-cron: warning: failed to kill {label}: {e}");
    }
    let reap_deadline = Instant::now() + REAP_GRACE_AFTER_KILL;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < reap_deadline => {
                thread::sleep(REAP_POLL_INTERVAL);
            }
            Ok(None) | Err(_) => {
                let owned_label = label.to_string();
                thread::spawn(move || {
                    if let Err(e) = child.wait() {
                        eprintln!(
                            "colab-cron: warning: background reap failed for {owned_label}: {e}"
                        );
                    }
                });
                return false;
            }
        }
    }
}

/// Runs `cmd` with `stdin = null`, drains `stdout`/`stderr` on background reader threads to
/// prevent pipe buffer deadlocks, and enforces `timeout` across both process exit and pipe close.
///
/// # Errors
/// Returns `DomainError::Dispatch` if spawning fails, polling fails, or `timeout` elapses.
pub fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<Output, DomainError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| DomainError::Dispatch(format!("spawn {label} failed: {e}")))?;

    let stdout_rx = spawn_pipe_reader(child.stdout.take());
    let stderr_rx = spawn_pipe_reader(child.stderr.take());
    let deadline = Instant::now() + timeout;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Bound pipe drain by the remaining timeout (or a short grace window) so a
                // detached descendant inheriting the pipe FD cannot block the scheduler thread.
                let drain_deadline = deadline.min(Instant::now() + PIPE_GRACE_AFTER_EXIT);
                let stdout = recv_pipe_before(&stdout_rx, drain_deadline);
                let stderr = recv_pipe_before(&stderr_rx, drain_deadline);
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let terminated = terminate_and_reap_bounded(child, label);
                    // Never block past the timeout waiting on descendants that kept pipes open.
                    let _stdout = stdout_rx.try_recv().unwrap_or_default();
                    let _stderr = stderr_rx.try_recv().unwrap_or_default();
                    let suffix = if terminated {
                        "and was terminated"
                    } else {
                        "(termination requested)"
                    };
                    return Err(DomainError::Dispatch(format!(
                        "{label} timed out after {}ms {suffix}",
                        timeout.as_millis()
                    )));
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                let _reaped = terminate_and_reap_bounded(child, label);
                let _stdout = stdout_rx.try_recv().unwrap_or_default();
                let _stderr = stderr_rx.try_recv().unwrap_or_default();
                return Err(DomainError::Dispatch(format!("wait {label} failed: {e}")));
            }
        }
    }
}
