use native_tls::{Certificate, TlsConnector, TlsStream};
use std::collections::VecDeque;
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

const DEFAULT_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 3500;
const MAX_LINE_BYTES: usize = 8192;
const TLS_READ_POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingCommand {
    Join(String),
    Public(String),
    Private { to: String, message: String },
    Exit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ServerEvent {
    Status(u16),
    Joined(String),
    Left(String),
    Public { from: String, message: String },
    Private { from: String, message: String },
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UserAction {
    Join(String),
    SendPublic(String),
    SendPrivate { to: String, message: String },
    Exit,
    Help,
    NoOp,
    LocalNotice(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JoinWaitState {
    Idle,
    Pending,
    Succeeded,
    Failed,
}

struct SharedClientState {
    username: Option<String>,
    pending: VecDeque<PendingCommand>,
    join_state: JoinWaitState,
    exiting: bool,
    disconnected: bool,
}

impl SharedClientState {
    fn new() -> Self {
        Self {
            username: None,
            pending: VecDeque::new(),
            join_state: JoinWaitState::Idle,
            exiting: false,
            disconnected: false,
        }
    }
}

/// Resolves `(connect_addr, tls_verify_host, cert_path)` from CLI args and env.
fn resolve_server_and_cert(args: &[String]) -> (String, String, String) {
    let raw_addr = args
        .get(1)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_HOST);

    let (connect_addr, verify_host) = if let Some(rest) = raw_addr.strip_prefix('[') {
        if let Some((host, port_part)) = rest.split_once(']') {
            if port_part.starts_with(':') && port_part.len() > 1 {
                (raw_addr.to_string(), host.to_string())
            } else {
                (format!("[{}]:{}", host, DEFAULT_PORT), host.to_string())
            }
        } else {
            (raw_addr.to_string(), raw_addr.to_string())
        }
    } else if raw_addr.matches(':').count() == 1 {
        let (host, _) = raw_addr.split_once(':').unwrap();
        (raw_addr.to_string(), host.to_string())
    } else if raw_addr.contains(':') {
        // Bare IPv6 address without brackets or port
        (format!("[{}]:{}", raw_addr, DEFAULT_PORT), raw_addr.to_string())
    } else {
        (
            format!("{}:{}", raw_addr, DEFAULT_PORT),
            raw_addr.to_string(),
        )
    };

    let cert_path = args
        .get(2)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("TLS_CERT_PATH").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "cert.pem".to_string());

    (connect_addr, verify_host, cert_path)
}

/// Builds a `TlsConnector` trusting the server's PEM certificate (`cert.pem`).
fn load_tls_connector(cert_path: &Path) -> io::Result<TlsConnector> {
    let cert_pem = fs::read(cert_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "Failed to read server certificate '{}': {}",
                cert_path.display(),
                e
            ),
        )
    })?;
    let cert = Certificate::from_pem(&cert_pem).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to parse PEM certificate '{}': {}", cert_path.display(), e),
        )
    })?;
    TlsConnector::builder()
        .add_root_certificate(cert)
        .build()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("Failed to create TlsConnector: {}", e),
            )
        })
}

/// Reads one strictly CRLF-terminated (`\r\n`) UTF-8 line from `tls`, polling with
/// `TLS_READ_POLL_INTERVAL` so concurrent outbound writes are never blocked.
fn read_next_tls_line(
    tls: &Arc<Mutex<TlsStream<TcpStream>>>,
    pending_in: &mut Vec<u8>,
) -> io::Result<Option<String>> {
    loop {
        for i in 1..pending_in.len() {
            if pending_in[i - 1] == b'\r' && pending_in[i] == b'\n' {
                let line_bytes = pending_in[..i - 1].to_vec();
                pending_in.drain(..=i);
                let line = String::from_utf8(line_bytes).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Server sent invalid UTF-8: {}", e),
                    )
                })?;
                return Ok(Some(line));
            }
        }

        let mut tmp = [0u8; 4096];
        let read_res = {
            let mut stream = match tls.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            stream.read(&mut tmp)
        };

        match read_res {
            Ok(0) => {
                if pending_in.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Server closed connection mid-line",
                ));
            }
            Ok(n) => {
                pending_in.extend_from_slice(&tmp[..n]);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Parses a single CRLF-stripped line from the server into a status code or push event.
fn parse_server_line(line: &str) -> ServerEvent {
    if line.len() == 3 && line.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(code) = line.parse::<u16>() {
            return ServerEvent::Status(code);
        }
    }

    if let Some(username) = line.strip_prefix("JOINED ") {
        return ServerEvent::Joined(username.to_string());
    }

    if let Some(username) = line.strip_prefix("LEFT ") {
        return ServerEvent::Left(username.to_string());
    }

    if let Some(rest) = line.strip_prefix("PUBLIC ") {
        if let Some((from, message)) = rest.split_once(' ') {
            return ServerEvent::Public {
                from: from.to_string(),
                message: message.to_string(),
            };
        }
    }

    if let Some(rest) = line.strip_prefix("PRIVATE ") {
        if let Some((from, message)) = rest.split_once(' ') {
            return ServerEvent::Private {
                from: from.to_string(),
                message: message.to_string(),
            };
        }
    }

    ServerEvent::Unknown(line.to_string())
}

/// Parses human-friendly user terminal input into a client action.
fn parse_user_input(raw_input: &str, in_room: bool) -> UserAction {
    let line = raw_input.trim_end_matches(['\r', '\n']);

    if !in_room {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("/exit") || trimmed.eq_ignore_ascii_case("/quit") {
            return UserAction::Exit;
        }
        if trimmed.eq_ignore_ascii_case("/help") {
            return UserAction::Help;
        }
        if trimmed.is_empty() {
            return UserAction::NoOp;
        }
        let username = if let Some(rest) = trimmed.strip_prefix("/join ") {
            rest.trim()
        } else {
            trimmed
        };
        return UserAction::Join(username.to_string());
    }

    if line.is_empty() {
        return UserAction::NoOp;
    }

    if let Some(escaped) = line.strip_prefix("//") {
        return UserAction::SendPublic(format!("/{}", escaped));
    }

    if line.starts_with('/') {
        let (cmd, rest) = match line.split_once(' ') {
            Some((c, r)) => (c, Some(r)),
            None => (line, None),
        };

        if cmd.eq_ignore_ascii_case("/exit") || cmd.eq_ignore_ascii_case("/quit") {
            return UserAction::Exit;
        }
        if cmd.eq_ignore_ascii_case("/help") {
            return UserAction::Help;
        }
        if cmd.eq_ignore_ascii_case("/pub") || cmd.eq_ignore_ascii_case("/say") {
            return UserAction::SendPublic(rest.unwrap_or("").to_string());
        }
        if cmd.eq_ignore_ascii_case("/dm")
            || cmd.eq_ignore_ascii_case("/pm")
            || cmd.eq_ignore_ascii_case("/msg")
            || cmd.eq_ignore_ascii_case("/w")
        {
            let Some(args) = rest else {
                return UserAction::LocalNotice("Usage: /dm <username> <message>".to_string());
            };
            let args = args.trim_start();
            let Some((to, message)) = args.split_once(' ') else {
                return UserAction::LocalNotice("Usage: /dm <username> <message>".to_string());
            };
            if to.is_empty() || message.is_empty() {
                return UserAction::LocalNotice("Usage: /dm <username> <message>".to_string());
            }
            return UserAction::SendPrivate {
                to: to.to_string(),
                message: message.to_string(),
            };
        }

        return UserAction::LocalNotice(format!(
            "Unknown command '{}'. Type /help for commands, or prefix with // to send a message starting with '/'.",
            cmd
        ));
    }

    UserAction::SendPublic(line.to_string())
}

/// Encodes a `PendingCommand` into its exact wire-protocol line (without `\r\n`).
fn encode_protocol_command(cmd: &PendingCommand) -> String {
    match cmd {
        PendingCommand::Join(username) => format!("JOIN {}", username),
        PendingCommand::Public(message) => format!("PUBLIC {}", message),
        PendingCommand::Private { to, message } => format!("PRIVATE {} {}", to, message),
        PendingCommand::Exit => "EXIT".to_string(),
    }
}

/// Translates a server status code and its originating command into a human-friendly message.
fn format_status_feedback(cmd: &PendingCommand, status: u16) -> Option<String> {
    match (cmd, status) {
        (PendingCommand::Join(name), 100) => {
            Some(format!("*** Joined chatroom as '{}' ***", name))
        }
        (PendingCommand::Join(name), 101) => Some(format!(
            "[Error] Username '{}' is already in use. Please choose another.",
            name
        )),
        (PendingCommand::Join(_), 102) => {
            Some("[Error] Username must be 16 characters or fewer.".to_string())
        }
        (PendingCommand::Join(_), 103) => Some(
            "[Error] Username may only contain letters (a-z, A-Z) and digits (0-9).".to_string(),
        ),
        (PendingCommand::Join(_), 104) => {
            Some("[Error] Username cannot be empty.".to_string())
        }

        (PendingCommand::Public(_), 300) => None,
        (PendingCommand::Public(_), 301) => {
            Some("[Error] Public message is too long (maximum 1000 characters).".to_string())
        }

        (PendingCommand::Private { to, message }, 400) => {
            Some(format!("[DM -> {}]: {}", to, message))
        }
        (PendingCommand::Private { to, .. }, 401) => {
            Some(format!("[Error] User '{}' is not in the chatroom.", to))
        }
        (PendingCommand::Private { .. }, 402) => {
            Some("[Error] Private message is too long (maximum 1000 characters).".to_string())
        }
        (PendingCommand::Private { to, .. }, 403) => Some(format!(
            "[Error] Invalid recipient '{}'. Usernames must be 1-16 letters/digits.",
            to
        )),

        (PendingCommand::Exit, 200) => Some("*** Disconnected from chatroom. ***".to_string()),

        (_, 500) => Some(
            "[Error] Server rejected the command (malformed, invalid state, or illegal line break)."
                .to_string(),
        ),
        (_, code) => Some(format!("[Server status {}]", code)),
    }
}

fn print_help(in_room: bool, out: &mut dyn Write) -> io::Result<()> {
    if in_room {
        writeln!(out, "Available commands:")?;
        writeln!(out, "  <message>             Send a public message to everyone")?;
        writeln!(out, "  /dm <user> <message>  Send a private message (aliases: /pm, /msg, /w)")?;
        writeln!(out, "  /pub <message>        Send a public message (even starting with '/')")?;
        writeln!(out, "  //<text>              Send a message starting with '/'")?;
        writeln!(out, "  /help                 Show this help message")?;
        writeln!(out, "  /exit                 Leave the chatroom and exit (alias: /quit)")?;
    } else {
        writeln!(out, "Before joining:")?;
        writeln!(out, "  <username>            Join with a username (1-16 letters/digits)")?;
        writeln!(out, "  /help                 Show this help message")?;
        writeln!(out, "  /exit                 Disconnect and exit (alias: /quit)")?;
    }
    out.flush()
}

/// Enqueues a `PendingCommand` and writes it over the TLS stream.
fn send_command(
    tls: &Arc<Mutex<TlsStream<TcpStream>>>,
    shared: &Arc<(Mutex<SharedClientState>, Condvar)>,
    cmd: PendingCommand,
) -> io::Result<()> {
    let wire = encode_protocol_command(&cmd);
    if wire.len() + 2 > MAX_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Command exceeds the 8192-byte protocol line limit",
        ));
    }

    {
        let (lock, _) = &**shared;
        let mut state = lock.lock().unwrap();
        if let PendingCommand::Join(_) = cmd {
            state.join_state = JoinWaitState::Pending;
        }
        state.pending.push_back(cmd);
    }

    let payload = format!("{}\r\n", wire);
    let write_res = {
        let mut stream = tls.lock().unwrap();
        stream
            .write_all(payload.as_bytes())
            .and_then(|_| stream.flush())
    };

    if let Err(e) = write_res {
        let (lock, cvar) = &**shared;
        let mut state = lock.lock().unwrap();
        state.pending.pop_back();
        if state.join_state == JoinWaitState::Pending {
            state.join_state = JoinWaitState::Failed;
        }
        state.disconnected = true;
        cvar.notify_all();
        return Err(e);
    }

    Ok(())
}

/// Background receiver loop reading CRLF lines over TLS and displaying server events.
fn receive_loop<W: Write>(
    tls: Arc<Mutex<TlsStream<TcpStream>>>,
    shared: Arc<(Mutex<SharedClientState>, Condvar)>,
    mut out: W,
) {
    let mut pending_in = Vec::new();

    loop {
        match read_next_tls_line(&tls, &mut pending_in) {
            Ok(Some(line)) => match parse_server_line(&line) {
                ServerEvent::Status(code) => {
                    let (lock, cvar) = &*shared;
                    let mut state = lock.lock().unwrap();
                    let cmd = state.pending.pop_front();
                    let mut should_break = false;

                    if let Some(ref pending_cmd) = cmd {
                        if let PendingCommand::Join(ref name) = *pending_cmd {
                            if code == 100 {
                                state.username = Some(name.clone());
                                state.join_state = JoinWaitState::Succeeded;
                            } else {
                                state.join_state = JoinWaitState::Failed;
                            }
                            cvar.notify_all();
                        }

                        if matches!(pending_cmd, PendingCommand::Exit) && code == 200 {
                            state.exiting = true;
                            state.disconnected = true;
                            cvar.notify_all();
                            should_break = true;
                        }

                        if let Some(msg) = format_status_feedback(pending_cmd, code) {
                            let _ = writeln!(out, "{}", msg);
                            let _ = out.flush();
                        }
                    } else {
                        let _ = writeln!(out, "[Server status {}]", code);
                        let _ = out.flush();
                    }

                    if should_break {
                        break;
                    }
                }
                ServerEvent::Joined(user) => {
                    let _ = writeln!(out, "*** {} joined the chatroom ***", user);
                    let _ = out.flush();
                }
                ServerEvent::Left(user) => {
                    let _ = writeln!(out, "*** {} left the chatroom ***", user);
                    let _ = out.flush();
                }
                ServerEvent::Public { from, message } => {
                    let _ = writeln!(out, "[{}]: {}", from, message);
                    let _ = out.flush();
                }
                ServerEvent::Private { from, message } => {
                    let _ = writeln!(out, "[DM from {}]: {}", from, message);
                    let _ = out.flush();
                }
                ServerEvent::Unknown(raw) => {
                    let _ = writeln!(out, "[Server]: {}", raw);
                    let _ = out.flush();
                }
            },
            Ok(None) => {
                let (lock, cvar) = &*shared;
                let mut state = lock.lock().unwrap();
                if !state.exiting {
                    let _ = writeln!(out, "*** Connection closed by server. ***");
                    let _ = out.flush();
                }
                state.disconnected = true;
                if state.join_state == JoinWaitState::Pending {
                    state.join_state = JoinWaitState::Failed;
                }
                cvar.notify_all();
                break;
            }
            Err(e) => {
                let (lock, cvar) = &*shared;
                let mut state = lock.lock().unwrap();
                if !state.exiting {
                    let _ = writeln!(out, "[Connection error]: {}", e);
                    let _ = out.flush();
                }
                state.disconnected = true;
                if state.join_state == JoinWaitState::Pending {
                    state.join_state = JoinWaitState::Failed;
                }
                cvar.notify_all();
                break;
            }
        }
    }
}

/// Runs the interactive TLS chatroom session using `tls_stream`, `input`, and `out`.
fn run_session<R: BufRead, W: Write + Send + 'static>(
    tls_stream: TlsStream<TcpStream>,
    mut input: R,
    out: W,
) -> io::Result<()> {
    tls_stream
        .get_ref()
        .set_read_timeout(Some(TLS_READ_POLL_INTERVAL))?;

    let tls = Arc::new(Mutex::new(tls_stream));
    let shared = Arc::new((Mutex::new(SharedClientState::new()), Condvar::new()));
    let shared_out = Arc::new(Mutex::new(out));

    let recv_tls = Arc::clone(&tls);
    let recv_shared = Arc::clone(&shared);
    let recv_out = Arc::clone(&shared_out);

    let recv_handle = thread::spawn(move || {
        receive_loop(recv_tls, recv_shared, SharedWriter(recv_out));
    });

    {
        let mut guard = shared_out.lock().unwrap();
        let _ = writeln!(
            guard,
            "TLS connection established! Enter a username (1-16 letters/digits) to join, or /help."
        );
        let _ = guard.flush();
    }

    let mut line_buf = String::new();

    loop {
        let (in_room, disconnected) = {
            let (lock, _) = &*shared;
            let state = lock.lock().unwrap();
            (state.username.is_some(), state.disconnected)
        };

        if disconnected {
            break;
        }

        {
            let mut guard = shared_out.lock().unwrap();
            if !in_room {
                let _ = write!(guard, "username> ");
            }
            let _ = guard.flush();
        }

        line_buf.clear();
        let bytes_read = input.read_line(&mut line_buf)?;
        if bytes_read == 0 {
            let _ = send_command(&tls, &shared, PendingCommand::Exit);
            break;
        }

        match parse_user_input(&line_buf, in_room) {
            UserAction::NoOp => continue,
            UserAction::Help => {
                let mut guard = shared_out.lock().unwrap();
                let _ = print_help(in_room, &mut *guard);
            }
            UserAction::LocalNotice(msg) => {
                let mut guard = shared_out.lock().unwrap();
                let _ = writeln!(guard, "{}", msg);
                let _ = guard.flush();
            }
            UserAction::Join(username) => {
                if let Err(e) = send_command(&tls, &shared, PendingCommand::Join(username)) {
                    let mut guard = shared_out.lock().unwrap();
                    let _ = writeln!(guard, "[Error] {}", e);
                    break;
                }

                let (lock, cvar) = &*shared;
                let mut state = lock.lock().unwrap();
                while state.join_state == JoinWaitState::Pending && !state.disconnected {
                    state = cvar.wait(state).unwrap();
                }

                if state.join_state == JoinWaitState::Succeeded && !state.disconnected {
                    let mut guard = shared_out.lock().unwrap();
                    let _ = writeln!(
                        guard,
                        "Type a message to broadcast, /dm <user> <msg> for private, /help, or /exit."
                    );
                    let _ = guard.flush();
                }
            }
            UserAction::SendPublic(message) => {
                if let Err(e) = send_command(&tls, &shared, PendingCommand::Public(message)) {
                    let mut guard = shared_out.lock().unwrap();
                    let _ = writeln!(guard, "[Error] {}", e);
                    if e.kind() != io::ErrorKind::InvalidInput {
                        break;
                    }
                }
            }
            UserAction::SendPrivate { to, message } => {
                if let Err(e) = send_command(&tls, &shared, PendingCommand::Private { to, message }) {
                    let mut guard = shared_out.lock().unwrap();
                    let _ = writeln!(guard, "[Error] {}", e);
                    if e.kind() != io::ErrorKind::InvalidInput {
                        break;
                    }
                }
            }
            UserAction::Exit => {
                let _ = send_command(&tls, &shared, PendingCommand::Exit);
                break;
            }
        }
    }

    {
        let (lock, cvar) = &*shared;
        let state = lock.lock().unwrap();
        let wait_result = cvar
            .wait_timeout_while(state, Duration::from_secs(2), |s| !s.disconnected)
            .unwrap();
        if !wait_result.0.disconnected {
            if let Ok(mut stream) = tls.lock() {
                let _ = stream.shutdown();
                let _ = stream.get_ref().shutdown(Shutdown::Both);
            }
        }
    }

    let _ = recv_handle.join();
    Ok(())
}

struct SharedWriter<W: Write>(Arc<Mutex<W>>);

impl<W: Write> Write for SharedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.0.lock().unwrap();
        guard.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self.0.lock().unwrap();
        guard.flush()
    }
}

fn connect_tls(connect_addr: &str, verify_host: &str, cert_path: &Path) -> io::Result<TlsStream<TcpStream>> {
    let connector = load_tls_connector(cert_path)?;
    let tcp = TcpStream::connect(connect_addr)?;
    connector.connect(verify_host, tcp).map_err(|e| {
        io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("TLS handshake/verification failed: {}", e),
        )
    })
}

fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    let (connect_addr, verify_host, cert_path) = resolve_server_and_cert(&args);

    println!(
        "Connecting to TLS chatroom server at {} (verifying host '{}' with '{}')...",
        connect_addr, verify_host, cert_path
    );
    let tls_stream = connect_tls(&connect_addr, &verify_host, Path::new(&cert_path))?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    run_session(tls_stream, stdin.lock(), stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use native_tls::{Identity, TlsAcceptor};
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::path::PathBuf;

    #[test]
    fn unit_resolve_server_and_cert() {
        assert_eq!(
            resolve_server_and_cert(&["tls_client".into()]),
            ("127.0.0.1:3500".into(), "127.0.0.1".into(), "cert.pem".into())
        );
        assert_eq!(
            resolve_server_and_cert(&["tls_client".into(), "146.86.117.11".into()]),
            (
                "146.86.117.11:3500".into(),
                "146.86.117.11".into(),
                "cert.pem".into()
            )
        );
        assert_eq!(
            resolve_server_and_cert(&[
                "tls_client".into(),
                "localhost:3501".into(),
                "custom/cert.pem".into()
            ]),
            (
                "localhost:3501".into(),
                "localhost".into(),
                "custom/cert.pem".into()
            )
        );
        assert_eq!(
            resolve_server_and_cert(&["tls_client".into(), "[::1]:3500".into()]),
            ("[::1]:3500".into(), "::1".into(), "cert.pem".into())
        );
    }

    #[test]
    fn unit_parse_user_input_and_server_events() {
        assert_eq!(parse_user_input("/quit\r\n", false), UserAction::Exit);
        assert_eq!(
            parse_user_input("/join alice\n", false),
            UserAction::Join("alice".into())
        );
        assert_eq!(
            parse_user_input("hello tls\n", true),
            UserAction::SendPublic("hello tls".into())
        );
        assert_eq!(
            parse_user_input("//slash\n", true),
            UserAction::SendPublic("/slash".into())
        );
        assert_eq!(
            parse_user_input("/dm bob secret msg\n", true),
            UserAction::SendPrivate {
                to: "bob".into(),
                message: "secret msg".into()
            }
        );
        assert_eq!(parse_server_line("100"), ServerEvent::Status(100));
        assert_eq!(
            parse_server_line("JOINED alice"),
            ServerEvent::Joined("alice".into())
        );
        assert_eq!(
            parse_server_line("PRIVATE bob hi"),
            ServerEvent::Private {
                from: "bob".into(),
                message: "hi".into()
            }
        );
    }

    fn test_cert_and_key() -> (PathBuf, PathBuf) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let cert = dir.join("cert.pem");
        let key = dir
            .parent()
            .unwrap()
            .join("tls_server")
            .join("certs")
            .join("key.pem");
        (cert, key)
    }

    fn read_crlf_from_tls<S: Read>(stream: &mut S) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).expect("read from tls");
            assert!(n > 0, "unexpected EOF waiting for line");
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n") {
                buf.truncate(buf.len() - 2);
                return String::from_utf8(buf).unwrap();
            }
        }
    }

    #[test]
    fn integration_tls_client_verifies_cert_and_completes_session() {
        let (cert_path, key_path) = test_cert_and_key();
        let cert_pem = fs::read(&cert_path).expect("read cert.pem");
        let key_pem = fs::read(&key_path).expect("read certs/key.pem");
        let identity = Identity::from_pkcs8(&cert_pem, &key_pem).expect("load pkcs8");
        let acceptor = TlsAcceptor::new(identity).expect("create acceptor");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();

        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept tcp");
            let mut tls = acceptor.accept(tcp).expect("accept tls");

            assert_eq!(read_crlf_from_tls(&mut tls), "JOIN bad!name");
            tls.write_all(b"103\r\n").unwrap();

            assert_eq!(read_crlf_from_tls(&mut tls), "JOIN alice");
            tls.write_all(b"JOINED alice\r\n100\r\n").unwrap();

            assert_eq!(read_crlf_from_tls(&mut tls), "PUBLIC hello over tls");
            tls.write_all(b"300\r\nPUBLIC alice hello over tls\r\n").unwrap();

            assert_eq!(read_crlf_from_tls(&mut tls), "PRIVATE ghost ping");
            tls.write_all(b"401\r\n").unwrap();

            assert_eq!(read_crlf_from_tls(&mut tls), "PRIVATE bob secret");
            tls.write_all(b"400\r\nPRIVATE bob hey back\r\n").unwrap();

            assert_eq!(read_crlf_from_tls(&mut tls), "EXIT");
            tls.write_all(b"200\r\n").unwrap();
            tls.flush().unwrap();
            let _ = tls.shutdown();
        });

        #[derive(Clone)]
        struct VecWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for VecWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        let out_writer = VecWriter(Arc::clone(&captured));
        let user_script = concat!(
            "bad!name\n",
            "alice\n",
            "hello over tls\n",
            "/dm ghost ping\n",
            "/dm bob secret\n",
            "/exit\n"
        );

        let tls_stream =
            connect_tls(&addr.to_string(), "127.0.0.1", &cert_path).expect("connect tls");
        run_session(tls_stream, Cursor::new(user_script.as_bytes()), out_writer).unwrap();
        server_handle.join().unwrap();

        let output = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(output.contains("letters (a-z, A-Z) and digits (0-9)"));
        assert!(output.contains("*** alice joined the chatroom ***"));
        assert!(output.contains("*** Joined chatroom as 'alice' ***"));
        assert!(output.contains("[alice]: hello over tls"));
        assert!(output.contains("User 'ghost' is not in the chatroom."));
        assert!(output.contains("[DM -> bob]: secret"));
        assert!(output.contains("[DM from bob]: hey back"));
        assert!(output.contains("*** Disconnected from chatroom. ***"));
    }

    #[test]
    fn integration_tls_client_rejects_untrusted_server() {
        let (cert_path, key_path) = test_cert_and_key();
        let cert_pem = fs::read(&cert_path).unwrap();
        let key_pem = fs::read(&key_path).unwrap();
        let acceptor = TlsAcceptor::new(Identity::from_pkcs8(&cert_pem, &key_pem).unwrap()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let _ = acceptor.accept(tcp);
        });

        // Default TlsConnector (without cert.pem) must fail verification.
        let connector = TlsConnector::new().unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        assert!(connector.connect("localhost", tcp).is_err());
        server_handle.join().unwrap();
    }
}
