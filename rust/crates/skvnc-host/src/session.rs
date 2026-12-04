//! One host session: the server side of the RFB handshake, then a view-only frame loop.
//!
//! Order of steps (ADR 0001 and 0002):
//! version, security list, VeNCrypt 0.2, X509Plain subtype, TLS 1.3,
//! password check with lockout, host consent, SecurityResult, ClientInit,
//! ServerInit, then frames on request. Input from the viewer is read and dropped.

use crate::capture::{CaptureError, Screen};
use rustls::{ServerConnection, StreamOwned};
use skvnc_auth::{verify_password, Lockout, LockoutConfig};
use skvnc_proto::{
    check_server_version, convert_from_server_format, encode_framebuffer_update,
    encode_security_list, encode_security_result, encode_server_init, encode_venc_subtypes,
    parse_client_message, parse_plain_auth, parse_protocol_version, parse_server_version,
    ClientMessage, ParseError, RawRect, SecurityType, FIXED_USERNAME, SERVER_PIXEL_FORMAT,
    SERVER_RFB_VERSION,
};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const IO_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_BUFFER: usize = 1024 * 1024;
const X509_PLAIN: u32 = 262;
const HOST_NAME: &str = "SKVNC";

/// Why a session ended.
#[derive(Debug)]
pub enum SessionError {
    Io(io::Error),
    Protocol(ParseError),
    /// The viewer went away. Not an error for the host.
    Closed,
    /// The viewer was refused: wrong password, lockout, unsupported client, or host denial.
    Refused(String),
    Capture(CaptureError),
    Setup(String),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::Io(e) => write!(f, "I/O error: {e}"),
            SessionError::Protocol(e) => write!(f, "protocol error: {e}"),
            SessionError::Closed => write!(f, "viewer disconnected"),
            SessionError::Refused(why) => write!(f, "refused: {why}"),
            SessionError::Capture(e) => write!(f, "{e}"),
            SessionError::Setup(why) => write!(f, "setup error: {why}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<io::Error> for SessionError {
    fn from(e: io::Error) -> Self {
        SessionError::Io(e)
    }
}

impl From<CaptureError> for SessionError {
    fn from(e: CaptureError) -> Self {
        SessionError::Capture(e)
    }
}

impl From<ParseError> for SessionError {
    fn from(e: ParseError) -> Self {
        SessionError::Protocol(e)
    }
}

/// Host state shared by sessions: identity, password hash, and lockout.
pub struct Host {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    password_hash: String,
    lockout: Mutex<Lockout>,
    started: Instant,
}

impl Host {
    pub fn new(cert_der: Vec<u8>, key_der: Vec<u8>, password_hash: String) -> Self {
        Host {
            cert_der,
            key_der,
            password_hash,
            lockout: Mutex::new(Lockout::new(LockoutConfig::default())),
            started: Instant::now(),
        }
    }

    fn now_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    fn lockout(&self) -> std::sync::MutexGuard<'_, Lockout> {
        self.lockout
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Accepts one connection and serves it until the viewer disconnects.
///
/// `consent` is called after the password is accepted, with the viewer's address.
/// Return `true` to allow the session. The default `main` asks on the terminal.
pub fn serve_one(
    listener: &TcpListener,
    host: &Host,
    screen_factory: &dyn Fn() -> Result<Screen, CaptureError>,
    consent: &dyn Fn(&str) -> bool,
) -> Result<String, SessionError> {
    let (stream, peer) = listener.accept()?;
    let peer_text = peer.to_string();
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.set_nodelay(true)?;
    handle(stream, host, screen_factory, consent, &peer_text)?;
    Ok(peer_text)
}

fn handle(
    mut stream: TcpStream,
    host: &Host,
    screen_factory: &dyn Fn() -> Result<Screen, CaptureError>,
    consent: &dyn Fn(&str) -> bool,
    peer: &str,
) -> Result<(), SessionError> {
    let mut buf: Vec<u8> = Vec::new();

    // 1. Protocol version.
    stream.write_all(SERVER_RFB_VERSION)?;
    read_msg(&mut stream, &mut buf, parse_protocol_version)?;

    // 2. Security: offer VeNCrypt only.
    stream.write_all(&encode_security_list(&[SecurityType::VeNCrypt.to_wire()]))?;
    let chosen = read_msg(&mut stream, &mut buf, first_byte)?;
    if chosen != SecurityType::VeNCrypt.to_wire() {
        stream.write_all(&encode_security_result(Some("unsupported security type")))?;
        return Err(SessionError::Refused(format!(
            "client chose security type {chosen}"
        )));
    }

    // 3. VeNCrypt version.
    stream.write_all(&[0, 2])?;
    let (major, minor) = read_msg(&mut stream, &mut buf, parse_server_version)?;
    if check_server_version(major, minor).is_err() || (major, minor) != (0, 2) {
        stream.write_all(&[1])?;
        return Err(SessionError::Refused("unsupported VeNCrypt version".into()));
    }
    stream.write_all(&[0])?;

    // 4. VeNCrypt subtype: X509Plain only.
    stream.write_all(&encode_venc_subtypes(&[X509_PLAIN]))?;
    let subtype = read_msg(&mut stream, &mut buf, first_u32)?;
    if subtype != X509_PLAIN {
        stream.write_all(&[1])?;
        return Err(SessionError::Refused(format!(
            "client chose subtype {subtype}"
        )));
    }
    stream.write_all(&[0])?;
    if !buf.is_empty() {
        // The client must wait for TLS. Data here means it sent something early.
        return Err(SessionError::Protocol(ParseError::Malformed(
            "data sent before TLS started",
        )));
    }

    // 5. TLS 1.3 with the host certificate.
    let tls_config = skvnc_transport::server_config(host.cert_der.clone(), host.key_der.clone())
        .map_err(|e| SessionError::Setup(e.to_string()))?;
    let conn = ServerConnection::new(tls_config).map_err(|e| SessionError::Setup(e.to_string()))?;
    let mut tls = StreamOwned::new(conn, stream);

    // 6. Password check (inside TLS), with lockout.
    let (username, password) = read_msg(&mut tls, &mut buf, |b| {
        parse_plain_auth(b).map(|(user, pass, n)| ((user, pass), n))
    })?;
    let verdict = check_credentials(host, &username, &password);
    if let Err(reason) = verdict {
        tls.write_all(&encode_security_result(Some(reason)))?;
        tls.flush()?;
        return Err(SessionError::Refused(format!("{peer}: {reason}")));
    }

    // 7. Host consent. Nothing is shared before this.
    if !consent(peer) {
        tls.write_all(&encode_security_result(Some(
            "connection refused by the host user",
        )))?;
        tls.flush()?;
        return Err(SessionError::Refused(format!(
            "{peer}: denied by host user"
        )));
    }

    // 8. SecurityResult OK, then ClientInit, then ServerInit.
    tls.write_all(&encode_security_result(None))?;
    tls.flush()?;
    let _shared = read_msg(&mut tls, &mut buf, first_byte)?;

    let screen = screen_factory()?;
    tls.write_all(&encode_server_init(
        screen.width,
        screen.height,
        &SERVER_PIXEL_FORMAT,
        HOST_NAME,
    ))?;
    tls.flush()?;

    // 9. Frame loop. View-only: input messages are read and dropped.
    let mut client_format = SERVER_PIXEL_FORMAT;
    loop {
        let msg = match read_msg(&mut tls, &mut buf, parse_client_message) {
            Ok(m) => m,
            Err(SessionError::Closed) => return Ok(()),
            Err(e) => return Err(e),
        };
        match msg {
            ClientMessage::SetPixelFormat(pf) => client_format = pf,
            ClientMessage::FramebufferUpdateRequest { .. } => {
                let pixels = screen.capture()?;
                let converted = convert_from_server_format(&pixels, &client_format)?;
                let rect = RawRect {
                    x: 0,
                    y: 0,
                    width: screen.width,
                    height: screen.height,
                    pixels: &converted,
                };
                tls.write_all(&encode_framebuffer_update(&[rect]))?;
                tls.flush()?;
            }
            ClientMessage::SetEncodings(_)
            | ClientMessage::KeyEvent { .. }
            | ClientMessage::PointerEvent { .. }
            | ClientMessage::ClientCutText(_) => {}
        }
    }
}

/// Checks the username and password. Returns a generic reason on failure, so the
/// viewer learns nothing about which part was wrong.
fn check_credentials(host: &Host, username: &[u8], password: &[u8]) -> Result<(), &'static str> {
    let mut lock = host.lockout();
    let now = host.now_secs();
    if lock.check(now).is_err() {
        return Err("too many failed attempts; try again later");
    }
    let user_ok = username == FIXED_USERNAME.as_bytes();
    let pass_ok = match std::str::from_utf8(password) {
        Ok(pw) => verify_password(pw, &host.password_hash).unwrap_or(false),
        Err(_) => false,
    };
    if user_ok && pass_ok {
        lock.record_success();
        Ok(())
    } else {
        lock.record_failure(now);
        Err("authentication failed")
    }
}

/// Reads exactly one message. Reads from `r` as needed. Bytes after the message stay in `buf`.
fn read_msg<R: Read, T>(
    r: &mut R,
    buf: &mut Vec<u8>,
    parse: impl Fn(&[u8]) -> Result<(T, usize), ParseError>,
) -> Result<T, SessionError> {
    loop {
        match parse(&buf[..]) {
            Ok((value, n)) => {
                buf.drain(..n);
                return Ok(value);
            }
            Err(ParseError::Incomplete) => {
                if buf.len() > MAX_BUFFER {
                    return Err(SessionError::Protocol(ParseError::Malformed(
                        "message too large",
                    )));
                }
                let mut chunk = [0u8; 4096];
                let n = r.read(&mut chunk)?;
                if n == 0 {
                    return Err(SessionError::Closed);
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) => return Err(SessionError::Protocol(e)),
        }
    }
}

fn first_byte(b: &[u8]) -> Result<(u8, usize), ParseError> {
    b.first().map(|&x| (x, 1)).ok_or(ParseError::Incomplete)
}

fn first_u32(b: &[u8]) -> Result<(u32, usize), ParseError> {
    if b.len() < 4 {
        return Err(ParseError::Incomplete);
    }
    Ok((u32::from_be_bytes([b[0], b[1], b[2], b[3]]), 4))
}
