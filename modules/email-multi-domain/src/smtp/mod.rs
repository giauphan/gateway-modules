//! Native Safe-Rust Inbound Catch-All ESMTP Server with Opportunistic `STARTTLS`.

pub mod tls;

use crate::domain::{extract_angle_address, EmailAddress, MAX_SMTP_MESSAGE_BYTES};
use crate::service::EmailMultiDomainService;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_ACTIVE_SMTP_SESSIONS: usize = 128;
const MAX_CMD_LINE_BYTES: usize = 16_384;
const MAX_RCPT_PER_MESSAGE: usize = 50;
const SESSION_IO_TIMEOUT_SECS: u64 = 60;

struct SmtpSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl SmtpSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= MAX_ACTIVE_SMTP_SESSIONS {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for SmtpSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct SmtpListenerHandle {
    local_addr: SocketAddr,
    has_tls: bool,
    stop_flag: Arc<AtomicBool>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

impl SmtpListenerHandle {
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.local_addr.port()
    }

    #[must_use]
    pub const fn has_starttls(&self) -> bool {
        self.has_tls
    }

    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Err(e) = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(250)) {
            if e.kind() != io::ErrorKind::ConnectionRefused {
                // Wakeup poke completed or listener already closed.
            }
        }
        if let Some(handle) = self.join_handle.take() {
            if let Err(e) = handle.join() {
                eprintln!("[email-multi-domain] Warning: SMTP listener thread join failed: {e:?}");
            }
        }
    }
}

impl Drop for SmtpListenerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Binds and spawns the multithreaded catch-all ESMTP listener.
///
/// # Errors
/// Returns `io::Error` if binding `<host>:<port>` or spawning the accept loop fails.
pub fn start_smtp_listener(
    host: &str,
    port: u16,
    hostname: String,
    tls_config: Option<Arc<ServerConfig>>,
    service: Arc<EmailMultiDomainService>,
) -> io::Result<SmtpListenerHandle> {
    let bind_host = if host.trim().is_empty() {
        "0.0.0.0"
    } else {
        host.trim()
    };
    let listener = TcpListener::bind((bind_host, port))?;
    let local_addr = listener.local_addr()?;
    let has_tls = tls_config.is_some();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop_flag);
    let active_sessions = Arc::new(AtomicUsize::new(0));

    service.set_runtime_smtp_status(local_addr.port(), has_tls);

    let join_handle = std::thread::Builder::new()
        .name("emd-smtp-accept".to_string())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_loop.load(Ordering::Acquire) {
                    break;
                }
                match incoming {
                    Ok(mut stream) => {
                        let Some(slot) = SmtpSlotGuard::try_acquire(&active_sessions) else {
                            if let Err(e) = stream
                                .write_all(b"421 4.3.2 Too many concurrent SMTP connections\r\n")
                            {
                                eprintln!("[email-multi-domain] SMTP busy write error: {e}");
                            }
                            continue;
                        };
                        let svc = Arc::clone(&service);
                        let host_banner = hostname.clone();
                        let tls_opt = tls_config.clone();
                        if let Err(e) = std::thread::Builder::new()
                            .name("emd-smtp-sess".to_string())
                            .spawn(move || {
                                let _guard = slot;
                                run_smtp_session(stream, &host_banner, tls_opt.as_ref(), &svc);
                            })
                        {
                            eprintln!("[email-multi-domain] SMTP session thread spawn error: {e}");
                        }
                    }
                    Err(e) => {
                        if stop_loop.load(Ordering::Acquire) {
                            break;
                        }
                        eprintln!("[email-multi-domain] SMTP accept error: {e}");
                    }
                }
            }
        })?;

    Ok(SmtpListenerHandle {
        local_addr,
        has_tls,
        stop_flag,
        join_handle: Some(join_handle),
    })
}

enum SessionIo {
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<StreamOwned<ServerConnection, TcpStream>>>),
}

impl SessionIo {
    const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    fn read_raw_line(&mut self, out: &mut Vec<u8>, max_len: usize) -> io::Result<usize> {
        out.clear();
        let reader: &mut dyn BufRead = match self {
            Self::Plain(r) => r,
            Self::Tls(r) => &mut **r,
        };
        let mut total = 0_usize;
        loop {
            let avail = reader.fill_buf()?;
            if avail.is_empty() {
                return Ok(total);
            }
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                let take_len = nl + 1;
                if total + take_len > max_len {
                    reader.consume(take_len);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "SMTP line exceeds maximum length",
                    ));
                }
                out.extend_from_slice(&avail[..take_len]);
                reader.consume(take_len);
                return Ok(total + take_len);
            }
            let chunk_len = avail.len();
            if total + chunk_len > max_len {
                reader.consume(chunk_len);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SMTP line exceeds maximum length",
                ));
            }
            out.extend_from_slice(avail);
            reader.consume(chunk_len);
            total += chunk_len;
        }
    }

    fn send_line(&mut self, line: &str) -> io::Result<()> {
        let writer: &mut dyn Write = match self {
            Self::Plain(r) => r.get_mut(),
            Self::Tls(r) => r.get_mut(),
        };
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\r\n")?;
        writer.flush()
    }

    fn can_upgrade_to_tls(&self) -> bool {
        match self {
            Self::Plain(plain_check) => plain_check.buffer().is_empty(),
            Self::Tls(_) => false,
        }
    }

    fn into_upgraded_tls(self, tls_cfg: Arc<ServerConfig>) -> Result<Self, String> {
        let Self::Plain(plain_reader) = self else {
            return Err("already in TLS mode".to_string());
        };
        if !plain_reader.buffer().is_empty() {
            return Err("command pipelining across STARTTLS is forbidden (RFC 3207)".to_string());
        }
        let mut tcp = plain_reader.into_inner();
        let mut conn = ServerConnection::new(tls_cfg)
            .map_err(|e| format!("TLS connection init failed: {e}"))?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)
                .map_err(|e| format!("STARTTLS handshake failed: {e}"))?;
        }
        Ok(Self::Tls(Box::new(BufReader::new(StreamOwned::new(
            conn, tcp,
        )))))
    }
}

#[derive(Default)]
struct EnvelopeState {
    mail_from: String,
    rcpt_tos: Vec<EmailAddress>,
}

impl EnvelopeState {
    fn reset(&mut self) {
        self.mail_from.clear();
        self.rcpt_tos.clear();
    }
}

fn run_smtp_session(
    stream: TcpStream,
    hostname: &str,
    tls_config: Option<&Arc<ServerConfig>>,
    service: &EmailMultiDomainService,
) {
    if let Err(e) = stream.set_read_timeout(Some(Duration::from_secs(SESSION_IO_TIMEOUT_SECS))) {
        eprintln!("[email-multi-domain] SMTP set_read_timeout error: {e}");
        return;
    }
    if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(SESSION_IO_TIMEOUT_SECS))) {
        eprintln!("[email-multi-domain] SMTP set_write_timeout error: {e}");
        return;
    }

    let mut io_opt = Some(SessionIo::Plain(BufReader::new(stream)));
    if let Some(ref mut io) = io_opt {
        if io
            .send_line(&format!("220 {hostname} ESMTP EmailMultiDomain Ready"))
            .is_err()
        {
            return;
        }
    }

    let mut env_state = EnvelopeState::default();
    let mut line_buf = Vec::with_capacity(512);

    while let Some(mut io) = io_opt.take() {
        let n = match io.read_raw_line(&mut line_buf, MAX_CMD_LINE_BYTES) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                if io.send_line("500 5.5.2 Command line too long").is_err() {
                    break;
                }
                io_opt = Some(io);
                continue;
            }
            Err(_) => break,
        };
        let line_str = String::from_utf8_lossy(&line_buf[..n]);
        let trimmed = line_str.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            io_opt = Some(io);
            continue;
        }

        match dispatch_smtp_command(io, trimmed, hostname, tls_config, &mut env_state, service) {
            ControlFlow::Continue(next_io) => io_opt = Some(next_io),
            ControlFlow::Break(()) => break,
        }
    }
}

fn dispatch_smtp_command(
    mut io: SessionIo,
    trimmed: &str,
    hostname: &str,
    tls_config: Option<&Arc<ServerConfig>>,
    env_state: &mut EnvelopeState,
    service: &EmailMultiDomainService,
) -> ControlFlow<(), SessionIo> {
    let (cmd_raw, arg_raw) = trimmed
        .split_once(' ')
        .map_or((trimmed, ""), |(c, a)| (c, a.trim()));
    let cmd = cmd_raw.to_ascii_uppercase();

    let res = match cmd.as_str() {
        "EHLO" => send_ehlo_capabilities(&mut io, hostname, tls_config.is_some()),
        "HELO" => io.send_line(&format!("250 {hostname}")),
        "STARTTLS" => return handle_starttls_cmd(io, tls_config, env_state),
        "MAIL" => handle_mail_from(&mut io, arg_raw, env_state),
        "RCPT" => handle_rcpt_to(&mut io, arg_raw, env_state, service),
        "DATA" => handle_data_phase(&mut io, env_state, service),
        "RSET" => {
            env_state.reset();
            io.send_line("250 2.0.0 Ok")
        }
        "NOOP" => io.send_line("250 2.0.0 Ok"),
        "VRFY" => io.send_line("252 2.1.5 Cannot VRFY user, but will accept message"),
        "QUIT" => {
            if io.send_line("221 2.0.0 Bye").is_err() {
                // Closing connection regardless.
            }
            return ControlFlow::Break(());
        }
        _ => io.send_line("502 5.5.1 Command not implemented"),
    };

    if res.is_err() {
        ControlFlow::Break(())
    } else {
        ControlFlow::Continue(io)
    }
}

fn handle_starttls_cmd(
    mut io: SessionIo,
    tls_config: Option<&Arc<ServerConfig>>,
    env_state: &mut EnvelopeState,
) -> ControlFlow<(), SessionIo> {
    let Some(cfg) = tls_config else {
        return if io.send_line("454 4.7.0 TLS not available").is_ok() {
            ControlFlow::Continue(io)
        } else {
            ControlFlow::Break(())
        };
    };
    if io.is_tls() {
        return if io.send_line("454 4.7.0 TLS already active").is_ok() {
            ControlFlow::Continue(io)
        } else {
            ControlFlow::Break(())
        };
    }
    if !io.can_upgrade_to_tls() {
        return ControlFlow::Break(());
    }
    if io.send_line("220 2.0.0 Ready to start TLS").is_err() {
        return ControlFlow::Break(());
    }
    match io.into_upgraded_tls(Arc::clone(cfg)) {
        Ok(upgraded) => {
            env_state.reset();
            ControlFlow::Continue(upgraded)
        }
        Err(_) => ControlFlow::Break(()),
    }
}

fn send_ehlo_capabilities(
    io: &mut SessionIo,
    hostname: &str,
    tls_configured: bool,
) -> io::Result<()> {
    io.send_line(&format!("250-{hostname}"))?;
    io.send_line(&format!("250-SIZE {MAX_SMTP_MESSAGE_BYTES}"))?;
    io.send_line("250-8BITMIME")?;
    io.send_line("250-SMTPUTF8")?;
    io.send_line("250-PIPELINING")?;
    if tls_configured && !io.is_tls() {
        io.send_line("250-STARTTLS")?;
    }
    io.send_line("250 HELP")
}

fn handle_mail_from(io: &mut SessionIo, arg: &str, env: &mut EnvelopeState) -> io::Result<()> {
    if arg.len() < 5 || !arg[..5].eq_ignore_ascii_case("FROM:") {
        return io.send_line("501 5.5.4 Syntax: MAIL FROM:<address>");
    }
    env.mail_from = extract_angle_address(&arg[5..]).to_string();
    env.rcpt_tos.clear();
    io.send_line("250 2.1.0 Ok")
}

fn handle_rcpt_to(
    io: &mut SessionIo,
    arg: &str,
    env: &mut EnvelopeState,
    service: &EmailMultiDomainService,
) -> io::Result<()> {
    if arg.len() < 3 || !arg[..3].eq_ignore_ascii_case("TO:") {
        return io.send_line("501 5.5.4 Syntax: RCPT TO:<address>");
    }
    let raw_addr = extract_angle_address(&arg[3..]);
    let Ok(addr) = EmailAddress::parse(raw_addr) else {
        return io.send_line("550 5.1.1 Bad recipient address");
    };
    let Ok(dom) = addr.domain() else {
        return io.send_line("550 5.1.1 Bad recipient domain");
    };
    match service.is_rcpt_domain_accepted(&dom) {
        Ok(true) => {}
        Ok(false) => return io.send_line("550 5.7.1 Relay access denied"),
        Err(_) => return io.send_line("451 4.3.0 Temporary domain lookup error"),
    }
    if env.rcpt_tos.len() >= MAX_RCPT_PER_MESSAGE {
        return io.send_line("452 4.5.3 Too many recipients");
    }
    if !env.rcpt_tos.contains(&addr) {
        env.rcpt_tos.push(addr);
    }
    io.send_line("250 2.1.5 Ok")
}

fn handle_data_phase(
    io: &mut SessionIo,
    env: &mut EnvelopeState,
    service: &EmailMultiDomainService,
) -> io::Result<()> {
    if env.rcpt_tos.is_empty() {
        return io.send_line("503 5.5.1 Need RCPT command");
    }
    io.send_line("354 End data with <CR><LF>.<CR><LF>")?;

    let mut data_buf: Vec<u8> = Vec::with_capacity(8192);
    let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
    let mut overflowed = false;

    loop {
        let n = io.read_raw_line(&mut line_buf, MAX_SMTP_MESSAGE_BYTES + 1024)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF during SMTP DATA",
            ));
        }
        let trimmed_eol = trim_crlf_slice(&line_buf[..n]);
        if trimmed_eol == b"." {
            break;
        }
        let unstuffed = if line_buf.starts_with(b"..") {
            &line_buf[1..n]
        } else {
            &line_buf[..n]
        };
        if !overflowed {
            if data_buf.len().saturating_add(unstuffed.len()) <= MAX_SMTP_MESSAGE_BYTES {
                data_buf.extend_from_slice(unstuffed);
            } else {
                data_buf.clear();
                overflowed = true;
            }
        }
    }

    let rcpts = std::mem::take(&mut env.rcpt_tos);
    if overflowed {
        return io.send_line("552 5.3.4 Message size exceeds fixed limit");
    }

    match service.ingest_raw_mime(&rcpts, &env.mail_from, &data_buf, "smtp") {
        Ok(_) => io.send_line("250 2.0.0 Ok: queued"),
        Err(e) => {
            eprintln!("[email-multi-domain] SMTP ingest error: {e}");
            io.send_line("451 4.3.0 Local message storage error")
        }
    }
}

fn trim_crlf_slice(mut s: &[u8]) -> &[u8] {
    while let Some(&last) = s.last() {
        if last == b'\r' || last == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}
