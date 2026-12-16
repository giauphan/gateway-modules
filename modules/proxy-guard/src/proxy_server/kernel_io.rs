//! Event-Driven Kernel Readiness Polling (`poll(2)`), Socket Liveness Probing (`MSG_PEEK`),
//! and Pooled Linux `splice(2)` Zero-Copy Pipe Relay (`v1.66.0`).
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::kernel_io`).
//! Isolates all thin POSIX/Linux syscall wrappers in one auditable module with strict RAII
//! file-descriptor ownership:
//! - Eliminates `thread::sleep(200..2000 µs)` busy-polling across `splice.rs` and `splice_tls.rs`
//!   (0% CPU on idle tunnels, microsecond wakeup latency).
//! - Moves sustained unmetered `Plain <-> Plain` `CONNECT` tunnel payloads through pooled Linux
//!   kernel pipes via `splice(2)` (`0` userspace payload copies).

use std::io::{self, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(unix)]
use std::os::fd::AsRawFd;

#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock};

/// Cumulative payload bytes relayed via zero-copy Linux `splice(2)` pipes (for diagnostics & tests).
static ZERO_COPY_SPLICED_BYTES: AtomicU64 = AtomicU64::new(0);

/// Returns cumulative bytes moved through the Linux `splice(2)` zero-copy fast path.
#[must_use]
pub fn zero_copy_spliced_bytes() -> u64 {
    ZERO_COPY_SPLICED_BYTES.load(Ordering::Relaxed)
}

/// Raises the process soft `RLIMIT_NOFILE` up to `min(target_soft, rlim_max)` without root/sudo
/// so high-concurrency tunnels + `splice(2)` pipe pairs never hit a `1024` FD ceiling (`EMFILE`).
/// Returns `Some((previous_soft, active_soft))` on Unix platforms.
#[allow(clippy::unnecessary_cast)]
pub fn raise_fd_soft_limit(target_soft: u64) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rlim` is a valid stack-allocated `libc::rlimit` struct.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
            return None;
        }
        let prev = rlim.rlim_cur as u64;
        let hard = rlim.rlim_max as u64;
        let desired = target_soft.min(hard);
        if desired > prev {
            rlim.rlim_cur = desired as libc::rlim_t;
            // SAFETY: `rlim.rlim_cur <= rlim.rlim_max` is guaranteed by `.min(hard)`.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) } == 0 {
                return Some((prev, desired));
            }
        }
        Some((prev, prev))
    }
    #[cfg(not(unix))]
    {
        let _ = target_soft;
        None
    }
}

/// Watches the on-disk `(dev, ino, mtime, size)` identity of `current_exe()` so long-lived
/// `--proxy-port` systemd daemons detect binary upgrades and gracefully drain & exit for hot-reload.
#[derive(Debug, Clone)]
pub struct BinaryIdentityWatcher {
    exe_path: std::path::PathBuf,
    dev: u64,
    ino: u64,
    mtime: i64,
    mtime_nsec: i64,
    size: u64,
}

impl BinaryIdentityWatcher {
    /// Captures the current on-disk identity of `exe_path` (or `std::env::current_exe()`).
    pub fn for_path(exe_path: std::path::PathBuf) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(&exe_path).ok()?;
            if !meta.is_file() || meta.len() == 0 {
                return None;
            }
            Some(Self {
                exe_path,
                dev: meta.dev(),
                ino: meta.ino(),
                mtime: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                size: meta.len(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = exe_path;
            None
        }
    }

    #[must_use]
    pub fn for_current_exe() -> Option<Self> {
        let raw = std::env::current_exe().ok()?;
        let cleaned = raw
            .to_str()
            .and_then(|s| s.strip_suffix(" (deleted)"))
            .map_or_else(|| raw.clone(), std::path::PathBuf::from);
        Self::for_path(cleaned)
    }

    /// Returns `true` when a valid, non-empty replacement binary has been written to `exe_path`.
    #[must_use]
    pub fn has_binary_changed_on_disk(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = std::fs::metadata(&self.exe_path) else {
                return false;
            };
            if !meta.is_file() || meta.len() == 0 {
                return false;
            }
            meta.dev() != self.dev
                || meta.ino() != self.ino
                || meta.mtime() != self.mtime
                || meta.mtime_nsec() != self.mtime_nsec
                || meta.len() != self.size
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

/// Blocks up to `max_wait` until `listener` has an incoming connection ready to `accept()`.
pub(super) fn wait_listener_ready(listener: &TcpListener, max_wait: Duration) {
    #[cfg(unix)]
    {
        let timeout_ms = i32::try_from(max_wait.as_millis().min(1_000))
            .unwrap_or(50)
            .max(1);
        let mut pfd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid stack-allocated `libc::pollfd` borrowing `listener`
        // for the duration of the synchronous `poll` syscall.
        let _ = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    }
    #[cfg(not(unix))]
    {
        let _ = listener;
        std::thread::sleep(max_wait);
    }
}

/// Blocks in the kernel via `poll(2)` until either `stream_a` or `stream_b` becomes ready for the
/// requested read/write direction (or error/hangup), or `max_wait` elapses.
pub(super) fn wait_bidirectional_ready(
    stream_a: &TcpStream,
    want_read_a: bool,
    want_write_a: bool,
    stream_b: &TcpStream,
    want_read_b: bool,
    want_write_b: bool,
    max_wait: Duration,
) {
    #[cfg(unix)]
    {
        let timeout_ms = i32::try_from(max_wait.as_millis().min(1_000))
            .unwrap_or(250)
            .max(1);
        let mut ev_a: libc::c_short = 0;
        if want_read_a {
            ev_a |= libc::POLLIN;
        }
        if want_write_a {
            ev_a |= libc::POLLOUT;
        }
        let mut ev_b: libc::c_short = 0;
        if want_read_b {
            ev_b |= libc::POLLIN;
        }
        if want_write_b {
            ev_b |= libc::POLLOUT;
        }
        let mut fds = [
            libc::pollfd {
                fd: stream_a.as_raw_fd(),
                events: ev_a,
                revents: 0,
            },
            libc::pollfd {
                fd: stream_b.as_raw_fd(),
                events: ev_b,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is a valid 2-element stack array whose FDs outlive this synchronous call.
        let _ = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
    }
    #[cfg(not(unix))]
    {
        let _ = (
            stream_a,
            want_read_a,
            want_write_a,
            stream_b,
            want_read_b,
            want_write_b,
        );
        std::thread::sleep(max_wait.min(Duration::from_millis(2)));
    }
}

/// Non-blockingly inspects an idle `TcpStream` via `MSG_PEEK | MSG_DONTWAIT` to confirm the peer
/// has not closed (`FIN` -> `0`) or reset (`ECONNRESET`) the socket while sitting in the pool.
pub(super) fn is_idle_tcp_alive(stream: &TcpStream, allow_unread_bytes: bool) -> bool {
    #[cfg(unix)]
    {
        let mut byte = 0u8;
        // SAFETY: `byte` is a valid 1-byte mutable stack buffer; `MSG_PEEK | MSG_DONTWAIT` never
        // mutates socket state on `EAGAIN` and never blocks.
        let n = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                (&mut byte as *mut u8).cast::<libc::c_void>(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n == 0 {
            return false;
        }
        if n > 0 {
            return allow_unread_bytes;
        }
        matches!(
            io::Error::last_os_error().kind(),
            ErrorKind::WouldBlock | ErrorKind::Interrupted
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (stream, allow_unread_bytes);
        true
    }
}

#[cfg(target_os = "linux")]
const MAX_POOLED_PIPE_PAIRS: usize = 64;
#[cfg(target_os = "linux")]
const TARGET_PIPE_CAPACITY_BYTES: libc::c_int = 256 * 1024;
#[cfg(target_os = "linux")]
const SPLICE_MAX_STEP_BYTES: usize = 128 * 1024;

#[cfg(target_os = "linux")]
pub(super) struct PipeChannel {
    rd_fd: RawFd,
    wr_fd: RawFd,
    pub(super) buffered: usize,
}

#[cfg(target_os = "linux")]
impl PipeChannel {
    fn open_new() -> Option<Self> {
        let mut fds = [-1, -1];
        // SAFETY: `fds` points to 2 valid `c_int` slots; `O_NONBLOCK | O_CLOEXEC` prevents blocking and FD inheritance.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 || fds[0] < 0 || fds[1] < 0 {
            return None;
        }
        // Best-effort pipe buffer resize to 256 KiB (ignores EPERM when above fs.pipe-max-size).
        // SAFETY: `fds[1]` is a newly created valid pipe FD.
        let _ = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, TARGET_PIPE_CAPACITY_BYTES) };
        Some(Self {
            rd_fd: fds[0],
            wr_fd: fds[1],
            buffered: 0,
        })
    }

    fn close_fds(&mut self) {
        if self.rd_fd >= 0 {
            // SAFETY: owned pipe read FD closed at most once (`rd_fd` set to `-1`).
            let _ = unsafe { libc::close(self.rd_fd) };
            self.rd_fd = -1;
        }
        if self.wr_fd >= 0 {
            // SAFETY: owned pipe write FD closed at most once (`wr_fd` set to `-1`).
            let _ = unsafe { libc::close(self.wr_fd) };
            self.wr_fd = -1;
        }
        self.buffered = 0;
    }
}

#[cfg(target_os = "linux")]
struct RawPipePair {
    a_to_b: (RawFd, RawFd),
    b_to_a: (RawFd, RawFd),
}

#[cfg(target_os = "linux")]
fn global_pipe_pool() -> &'static Mutex<Vec<RawPipePair>> {
    static POOL: OnceLock<Mutex<Vec<RawPipePair>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Vec::with_capacity(16)))
}

/// RAII bidirectional Linux `splice(2)` pipe pair.
/// Returns pipes to the global pool ONLY when both directions are 100% drained (`buffered == 0`),
/// closing FDs directly on any partial abort so cross-tunnel byte leakage is impossible.
#[cfg(target_os = "linux")]
pub(super) struct PooledSplicePipes {
    pub(super) a_to_b: PipeChannel,
    pub(super) b_to_a: PipeChannel,
}

#[cfg(target_os = "linux")]
impl PooledSplicePipes {
    pub(super) fn checkout() -> Option<Self> {
        if let Ok(mut pool) = global_pipe_pool().lock() {
            if let Some(pair) = pool.pop() {
                return Some(Self {
                    a_to_b: PipeChannel {
                        rd_fd: pair.a_to_b.0,
                        wr_fd: pair.a_to_b.1,
                        buffered: 0,
                    },
                    b_to_a: PipeChannel {
                        rd_fd: pair.b_to_a.0,
                        wr_fd: pair.b_to_a.1,
                        buffered: 0,
                    },
                });
            }
        }
        let mut ab = PipeChannel::open_new()?;
        let Some(ba) = PipeChannel::open_new() else {
            ab.close_fds();
            return None;
        };
        Some(Self {
            a_to_b: ab,
            b_to_a: ba,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for PooledSplicePipes {
    fn drop(&mut self) {
        if self.a_to_b.buffered == 0
            && self.b_to_a.buffered == 0
            && self.a_to_b.rd_fd >= 0
            && self.b_to_a.rd_fd >= 0
        {
            if let Ok(mut pool) = global_pipe_pool().lock() {
                if pool.len() < MAX_POOLED_PIPE_PAIRS {
                    let pair = RawPipePair {
                        a_to_b: (self.a_to_b.rd_fd, self.a_to_b.wr_fd),
                        b_to_a: (self.b_to_a.rd_fd, self.b_to_a.wr_fd),
                    };
                    self.a_to_b.rd_fd = -1;
                    self.a_to_b.wr_fd = -1;
                    self.b_to_a.rd_fd = -1;
                    self.b_to_a.wr_fd = -1;
                    pool.push(pair);
                    return;
                }
            }
        }
        self.a_to_b.close_fds();
        self.b_to_a.close_fds();
    }
}

#[cfg(target_os = "linux")]
pub(super) struct SpliceDirectionStep {
    pub(super) bytes_read_from_src: u64,
    pub(super) did_work: bool,
    pub(super) src_eof: bool,
    pub(super) fatal_err: bool,
    pub(super) unsupported: bool,
}

#[cfg(target_os = "linux")]
fn drain_pipe_to_socket(pipe: &mut PipeChannel, dst_fd: RawFd) -> Result<bool, ()> {
    let mut moved_any = false;
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    while pipe.buffered > 0 {
        // SAFETY: `pipe.rd_fd` and `dst_fd` are valid open FDs; null offsets are required for pipes/sockets.
        let n = unsafe {
            libc::splice(
                pipe.rd_fd,
                std::ptr::null_mut(),
                dst_fd,
                std::ptr::null_mut(),
                pipe.buffered,
                flags,
            )
        };
        if n > 0 {
            let moved = n as usize;
            pipe.buffered = pipe.buffered.saturating_sub(moved);
            ZERO_COPY_SPLICED_BYTES.fetch_add(moved as u64, Ordering::Relaxed);
            moved_any = true;
        } else if n == 0 {
            return Err(());
        } else {
            let err = io::Error::last_os_error();
            match err.kind() {
                ErrorKind::WouldBlock => break,
                ErrorKind::Interrupted => continue,
                _ => return Err(()),
            }
        }
    }
    Ok(moved_any)
}

/// Performs one non-blocking zero-copy `src_sock -> pipe -> dst_sock` relay step on Linux.
#[cfg(target_os = "linux")]
pub(super) fn splice_socket_direction(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: &mut PipeChannel,
    src_already_eof: bool,
) -> SpliceDirectionStep {
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut out = SpliceDirectionStep {
        bytes_read_from_src: 0,
        did_work: false,
        src_eof: src_already_eof,
        fatal_err: false,
        unsupported: false,
    };

    match drain_pipe_to_socket(pipe, dst_fd) {
        Ok(true) => out.did_work = true,
        Ok(false) => {}
        Err(()) => {
            out.fatal_err = true;
            return out;
        }
    }

    if !out.src_eof && pipe.buffered < SPLICE_MAX_STEP_BYTES {
        let room = SPLICE_MAX_STEP_BYTES - pipe.buffered;
        let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
        loop {
            // SAFETY: `src_fd` and `pipe.wr_fd` are valid open FDs; null offsets required for sockets/pipes.
            let n = unsafe {
                libc::splice(
                    src_fd,
                    std::ptr::null_mut(),
                    pipe.wr_fd,
                    std::ptr::null_mut(),
                    room,
                    flags,
                )
            };
            if n > 0 {
                let pulled = n as usize;
                pipe.buffered = pipe.buffered.saturating_add(pulled);
                out.bytes_read_from_src = out.bytes_read_from_src.saturating_add(pulled as u64);
                out.did_work = true;
                break;
            } else if n == 0 {
                out.src_eof = true;
                out.did_work = true;
                break;
            } else {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS))
                    && pipe.buffered == 0
                {
                    out.unsupported = true;
                    return out;
                }
                match err.kind() {
                    ErrorKind::WouldBlock => break,
                    ErrorKind::Interrupted => continue,
                    _ => {
                        out.src_eof = true;
                        out.fatal_err = true;
                        return out;
                    }
                }
            }
        }

        if pipe.buffered > 0 {
            match drain_pipe_to_socket(pipe, dst_fd) {
                Ok(true) => out.did_work = true,
                Ok(false) => {}
                Err(()) => {
                    out.fatal_err = true;
                    return out;
                }
            }
        }
    }
    out
}
