//! Stderr-only structured logger so `stdout` remains pure JSON-RPC in `stdio-stream` mode.

use std::io;

pub fn log_message(level: &str, component: &str, message: &str) {
    if std::env::var("MUSE_AI_QUIET_LOGS").ok().as_deref() == Some("1") {
        return;
    }
    eprintln!("[muse-ai][{level}][{component}] {message}");
}

pub fn cleanup_expired_logs_default() -> io::Result<usize> {
    Ok(0)
}
