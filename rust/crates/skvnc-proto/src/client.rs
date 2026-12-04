//! Sans-I/O client handshake: RFB 3.8, VeNCrypt 0.2 (X509Plain), ClientInit, ServerInit.
//!
//! The caller owns the socket and the TLS session. The steps are:
//! 1. Call `feed` with every chunk of bytes read before TLS starts.
//! 2. When `Action::StartTls` arrives, run TLS. Check the server certificate
//!    fingerprint against the pinned value. Then call `tls_established`, and
//!    feed the bytes of the `pending` field into `feed` first.
//! 3. Feed decrypted bytes into `feed` until `Action::Done`.
//!
//! Passwords are kept in `Zeroizing` buffers. `Debug` output never shows them.
//! See `docs/adr/0001-protocol-rfb-over-tls.md` and `0002-authentication-and-password.md`.

use crate::init::{encode_client_init, parse_server_init, ServerInit};
use crate::security::{parse_security_list, select_security, SecurityError, MAX_REASON_LEN};
use crate::venc::{
    check_server_version, encode_client_version, encode_subtype_choice, parse_server_version,
    parse_subtype_ack, parse_subtype_list, parse_version_ack, select_subtype, VeNCryptError,
};
use crate::version::parse_protocol_version;
use crate::ParseError;
use std::fmt;
use zeroize::Zeroizing;

/// The username SKVNC sends in VeNCrypt Plain authentication (ADR 0002).
pub const FIXED_USERNAME: &str = "skvnc";
/// Longest password accepted, in bytes. Matches `skvnc-auth`.
pub const MAX_PASSWORD_BYTES: usize = 128;

const CLIENT_RFB_VERSION: &[u8; 12] = b"RFB 003.008\n";

/// Something the caller must do next.
pub enum Action {
    /// Send these bytes to the server.
    Send(Vec<u8>),
    /// Send these bytes to the server. They contain a password, so the buffer
    /// is wiped on drop.
    SendSecret(Zeroizing<Vec<u8>>),
    /// Start TLS. `pending` holds bytes already received that belong to the TLS
    /// session. Feed them into TLS before reading from the socket.
    StartTls { pending: Vec<u8> },
    /// The handshake is complete.
    Done(ServerInit),
}

impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::Send(bytes) => write!(f, "Send({} bytes)", bytes.len()),
            Action::SendSecret(_) => write!(f, "SendSecret(<redacted>)"),
            Action::StartTls { pending } => {
                write!(f, "StartTls {{ pending: {} bytes }}", pending.len())
            }
            Action::Done(init) => write!(f, "Done({}x{})", init.width, init.height),
        }
    }
}

/// Why the handshake failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// The server sent malformed or unsupported data.
    Protocol(ParseError),
    /// The server's security offer was refused or unacceptable.
    Security(SecurityError),
    /// VeNCrypt negotiation failed.
    VeNCrypt(VeNCryptError),
    /// The server rejected the password. The string is the server's reason.
    AuthFailed(String),
    /// The password does not meet the length or character rules.
    InvalidPassword,
    /// Bytes arrived while TLS was being set up. Only the TLS layer may read them.
    UnexpectedData,
    /// `tls_established` was called outside the TLS step.
    WrongPhase,
    /// Data arrived after the handshake finished.
    Finished,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::Protocol(e) => write!(f, "protocol error: {e}"),
            HandshakeError::Security(e) => write!(f, "security error: {e}"),
            HandshakeError::VeNCrypt(e) => write!(f, "VeNCrypt error: {e}"),
            HandshakeError::AuthFailed(reason) => write!(f, "authentication failed: {reason}"),
            HandshakeError::InvalidPassword => write!(f, "password is not valid"),
            HandshakeError::UnexpectedData => write!(f, "unexpected data during TLS setup"),
            HandshakeError::WrongPhase => write!(f, "handshake is not waiting for TLS"),
            HandshakeError::Finished => write!(f, "handshake already finished"),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<ParseError> for HandshakeError {
    fn from(e: ParseError) -> Self {
        HandshakeError::Protocol(e)
    }
}

impl From<SecurityError> for HandshakeError {
    fn from(e: SecurityError) -> Self {
        HandshakeError::Security(e)
    }
}

impl From<VeNCryptError> for HandshakeError {
    fn from(e: VeNCryptError) -> Self {
        HandshakeError::VeNCrypt(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    ServerVersion,
    SecurityList,
    VeNCryptVersion,
    VeNCryptVersionAck,
    SubtypeList,
    SubtypeAck,
    /// Waiting for the caller to finish TLS.
    Tls,
    SecurityResult,
    ServerInit,
    Done,
}

/// Client side of the RFB handshake. Sans-I/O: no sockets, no clock.
pub struct ClientHandshake {
    phase: Phase,
    buf: Vec<u8>,
    password: Zeroizing<Vec<u8>>,
    shared: bool,
}

impl fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientHandshake")
            .field("phase", &self.phase)
            .field("buffered", &self.buf.len())
            .field("password", &"<redacted>")
            .finish()
    }
}

impl ClientHandshake {
    /// Creates a handshake. `shared` asks the server to keep other clients connected.
    pub fn new(password: &str, shared: bool) -> Result<Self, HandshakeError> {
        if password.is_empty()
            || password.len() > MAX_PASSWORD_BYTES
            || password.chars().any(char::is_control)
        {
            return Err(HandshakeError::InvalidPassword);
        }
        Ok(ClientHandshake {
            phase: Phase::ServerVersion,
            buf: Vec::new(),
            password: Zeroizing::new(password.as_bytes().to_vec()),
            shared,
        })
    }

    /// Feeds bytes received from the server before TLS starts, or decrypted bytes after it.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Action>, HandshakeError> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        match self.phase {
            Phase::Tls => return Err(HandshakeError::UnexpectedData),
            Phase::Done => return Err(HandshakeError::Finished),
            _ => {}
        }
        self.buf.extend_from_slice(bytes);
        self.advance()
    }

    /// Call after the caller has completed TLS and checked the certificate.
    /// Returns the password message to send. It must go over TLS.
    pub fn tls_established(&mut self) -> Result<Vec<Action>, HandshakeError> {
        if self.phase != Phase::Tls {
            return Err(HandshakeError::WrongPhase);
        }
        let creds = encode_plain_auth(FIXED_USERNAME.as_bytes(), self.password.as_slice());
        self.phase = Phase::SecurityResult;
        Ok(vec![Action::SendSecret(creds)])
    }

    /// Runs as many steps as the buffered bytes allow.
    fn advance(&mut self) -> Result<Vec<Action>, HandshakeError> {
        let mut out = Vec::new();
        while self.step(&mut out)? {}
        Ok(out)
    }

    /// Runs one step. Returns `Ok(true)` if progress was made, `Ok(false)` if more bytes are needed.
    fn step(&mut self, out: &mut Vec<Action>) -> Result<bool, HandshakeError> {
        match self.phase {
            Phase::ServerVersion => {
                let Some((_version, n)) = wait(parse_protocol_version(&self.buf))? else {
                    return Ok(false);
                };
                self.consume(n);
                out.push(Action::Send(CLIENT_RFB_VERSION.to_vec()));
                self.phase = Phase::SecurityList;
            }
            Phase::SecurityList => {
                let Some((list, n)) = wait(parse_security_list(&self.buf))? else {
                    return Ok(false);
                };
                self.consume(n);
                let chosen = select_security(&list)?;
                out.push(Action::Send(vec![chosen.to_wire()]));
                self.phase = Phase::VeNCryptVersion;
            }
            Phase::VeNCryptVersion => {
                let Some(((major, minor), n)) = wait(parse_server_version(&self.buf))? else {
                    return Ok(false);
                };
                check_server_version(major, minor)?;
                self.consume(n);
                out.push(Action::Send(encode_client_version().to_vec()));
                self.phase = Phase::VeNCryptVersionAck;
            }
            Phase::VeNCryptVersionAck => {
                if self.buf.is_empty() {
                    return Ok(false);
                }
                let n = parse_version_ack(&self.buf)?;
                self.consume(n);
                self.phase = Phase::SubtypeList;
            }
            Phase::SubtypeList => {
                let Some((offered, n)) = wait(parse_subtype_list(&self.buf))? else {
                    return Ok(false);
                };
                self.consume(n);
                let chosen = select_subtype(&offered)?;
                out.push(Action::Send(encode_subtype_choice(chosen).to_vec()));
                self.phase = Phase::SubtypeAck;
            }
            Phase::SubtypeAck => {
                if self.buf.is_empty() {
                    return Ok(false);
                }
                let n = parse_subtype_ack(&self.buf)?;
                self.consume(n);
                let pending = std::mem::take(&mut self.buf);
                out.push(Action::StartTls { pending });
                self.phase = Phase::Tls;
            }
            Phase::Tls | Phase::Done => return Ok(false),
            Phase::SecurityResult => return self.security_result(out),
            Phase::ServerInit => {
                let Some((init, n)) = wait(parse_server_init(&self.buf))? else {
                    return Ok(false);
                };
                self.consume(n);
                out.push(Action::Done(init));
                self.phase = Phase::Done;
            }
        }
        Ok(true)
    }

    /// Reads the SecurityResult message (RFC 6143 section 7.1.3). Zero means success.
    /// Otherwise a 4-byte length and a reason follow.
    fn security_result(&mut self, out: &mut Vec<Action>) -> Result<bool, HandshakeError> {
        if self.buf.len() < 4 {
            return Ok(false);
        }
        let code = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        if code == 0 {
            self.consume(4);
            out.push(Action::Send(encode_client_init(self.shared).to_vec()));
            self.phase = Phase::ServerInit;
            return Ok(true);
        }
        if self.buf.len() < 8 {
            return Ok(false);
        }
        let len = u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) as usize;
        if len > MAX_REASON_LEN {
            return Err(HandshakeError::Protocol(ParseError::Malformed(
                "failure reason too long",
            )));
        }
        if self.buf.len() < 8 + len {
            return Ok(false);
        }
        let reason = String::from_utf8_lossy(&self.buf[8..8 + len]).into_owned();
        Err(HandshakeError::AuthFailed(reason))
    }

    fn consume(&mut self, n: usize) {
        self.buf.drain(..n);
    }
}

/// Maps "not enough bytes yet" to `None`. Real errors pass through.
fn wait<T>(result: Result<T, ParseError>) -> Result<Option<T>, HandshakeError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(ParseError::Incomplete) => Ok(None),
        Err(e) => Err(HandshakeError::Protocol(e)),
    }
}

/// Encodes VeNCrypt Plain credentials: u32 username length, u32 password length,
/// username, password. Lengths are big-endian.
fn encode_plain_auth(username: &[u8], password: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Vec::with_capacity(8 + username.len() + password.len());
    v.extend_from_slice(&(username.len() as u32).to_be_bytes());
    v.extend_from_slice(&(password.len() as u32).to_be_bytes());
    v.extend_from_slice(username);
    v.extend_from_slice(password);
    Zeroizing::new(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "a-long-random-pass-1";

    fn server_init_bytes() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&800u16.to_be_bytes());
        v.extend_from_slice(&600u16.to_be_bytes());
        v.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
        v.extend_from_slice(&4u32.to_be_bytes());
        v.extend_from_slice(b"desk");
        v
    }

    /// Everything the server sends before TLS.
    fn pre_tls_server_bytes() -> Vec<u8> {
        let mut v = b"RFB 003.008\n".to_vec();
        v.extend_from_slice(&[1, 19]); // one type offered: VeNCrypt
        v.extend_from_slice(&[0, 2]); // VeNCrypt 0.2
        v.push(0); // version accepted
        v.push(2); // two subtypes
        v.extend_from_slice(&259u32.to_be_bytes()); // TLSPlain
        v.extend_from_slice(&262u32.to_be_bytes()); // X509Plain
        v.push(0); // subtype accepted
        v
    }

    /// Describes an action without its secret contents, so flows can be compared.
    fn describe(actions: &[Action]) -> Vec<String> {
        actions.iter().map(|a| format!("{a:?}")).collect()
    }

    /// Returns the error from a feed call, or panics if it succeeded.
    fn fail(result: Result<Vec<Action>, HandshakeError>) -> HandshakeError {
        match result {
            Err(e) => e,
            Ok(actions) => panic!("expected an error, got {:?}", describe(&actions)),
        }
    }

    fn payload(action: &Action) -> Option<Vec<u8>> {
        match action {
            Action::Send(b) => Some(b.clone()),
            Action::SendSecret(b) => Some(b.as_slice().to_vec()),
            _ => None,
        }
    }

    #[test]
    fn full_handshake_in_one_chunk() {
        let mut hs = ClientHandshake::new(PASSWORD, true).unwrap();
        let actions = hs.feed(&pre_tls_server_bytes()).unwrap();
        assert_eq!(actions.len(), 5, "{:?}", describe(&actions));
        assert_eq!(payload(&actions[0]).unwrap(), b"RFB 003.008\n");
        assert_eq!(payload(&actions[1]).unwrap(), vec![19]);
        assert_eq!(payload(&actions[2]).unwrap(), vec![0, 2]);
        assert_eq!(payload(&actions[3]).unwrap(), vec![0, 0, 1, 6]); // X509Plain
        assert!(matches!(&actions[4], Action::StartTls { pending } if pending.is_empty()));

        let actions = hs.tls_established().unwrap();
        let creds = payload(&actions[0]).unwrap();
        // u32 username length (5), u32 password length, "skvnc", password.
        assert_eq!(&creds[0..4], &5u32.to_be_bytes());
        assert_eq!(&creds[4..8], &(PASSWORD.len() as u32).to_be_bytes());
        assert_eq!(&creds[8..13], b"skvnc");
        assert_eq!(&creds[13..], PASSWORD.as_bytes());

        let mut after_tls = vec![0, 0, 0, 0]; // SecurityResult OK
        after_tls.extend_from_slice(&server_init_bytes());
        let actions = hs.feed(&after_tls).unwrap();
        assert_eq!(payload(&actions[0]).unwrap(), vec![1]); // ClientInit, shared
        match &actions[1] {
            Action::Done(init) => {
                assert_eq!((init.width, init.height), (800, 600));
                assert_eq!(init.name, "desk");
            }
            other => panic!("expected Done, got {other:?}"),
        }
    }

    #[test]
    fn byte_by_byte_gives_same_flow() {
        let mut whole = ClientHandshake::new(PASSWORD, false).unwrap();
        let whole_actions = whole.feed(&pre_tls_server_bytes()).unwrap();

        let mut split = ClientHandshake::new(PASSWORD, false).unwrap();
        let mut split_actions = Vec::new();
        for b in pre_tls_server_bytes() {
            split_actions.extend(split.feed(&[b]).unwrap());
        }
        assert_eq!(describe(&whole_actions), describe(&split_actions));
    }

    #[test]
    fn auth_failure_reports_server_reason() {
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        hs.feed(&pre_tls_server_bytes()).unwrap();
        hs.tls_established().unwrap();
        let mut result = vec![0, 0, 0, 1];
        result.extend_from_slice(&3u32.to_be_bytes());
        result.extend_from_slice(b"bad");
        assert_eq!(
            fail(hs.feed(&result)),
            HandshakeError::AuthFailed("bad".into())
        );
    }

    #[test]
    fn server_refusal_at_security_list() {
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        let mut refusal = vec![0];
        refusal.extend_from_slice(&3u32.to_be_bytes());
        refusal.extend_from_slice(b"abc");
        assert_eq!(
            fail(hs.feed(&[b"RFB 003.008\n".as_slice(), &refusal].concat())),
            HandshakeError::Security(SecurityError::ServerRefused("abc".into()))
        );
    }

    #[test]
    fn refuses_servers_without_tls() {
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        let bytes = [b"RFB 003.008\n".as_slice(), &[2, 1, 2]].concat();
        assert_eq!(
            fail(hs.feed(&bytes)),
            HandshakeError::Security(SecurityError::NoTlsOffered)
        );
    }

    #[test]
    fn refuses_tls_plain_only_servers() {
        // TLSPlain is anonymous TLS and cannot be verified, so it is refused.
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        let mut bytes = b"RFB 003.008\n".to_vec();
        bytes.extend_from_slice(&[1, 19, 0, 2, 0, 1]);
        bytes.extend_from_slice(&259u32.to_be_bytes());
        assert_eq!(
            fail(hs.feed(&bytes)),
            HandshakeError::VeNCrypt(VeNCryptError::NoAcceptableSubtype)
        );
    }

    #[test]
    fn refuses_old_vencrypt_version() {
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        let mut bytes = b"RFB 003.008\n".to_vec();
        bytes.extend_from_slice(&[1, 19, 0, 1]);
        assert_eq!(
            fail(hs.feed(&bytes)),
            HandshakeError::VeNCrypt(VeNCryptError::UnsupportedVersion { major: 0, minor: 1 })
        );
    }

    #[test]
    fn bytes_during_tls_setup_are_rejected() {
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        hs.feed(&pre_tls_server_bytes()).unwrap();
        assert_eq!(fail(hs.feed(&[1, 2, 3])), HandshakeError::UnexpectedData);
        assert_eq!(hs.feed(&[]).unwrap().len(), 0);
    }

    #[test]
    fn tls_bytes_after_subtype_ack_are_handed_over() {
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        let mut bytes = pre_tls_server_bytes();
        bytes.extend_from_slice(&[0x16, 0x03, 0x03]); // start of a TLS record
        let actions = hs.feed(&bytes).unwrap();
        match actions.last() {
            Some(Action::StartTls { pending }) => assert_eq!(pending, &vec![0x16, 0x03, 0x03]),
            other => panic!("expected StartTls, got {other:?}"),
        }
    }

    #[test]
    fn tls_established_out_of_order_is_an_error() {
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        assert!(matches!(
            hs.tls_established(),
            Err(HandshakeError::WrongPhase)
        ));
    }

    #[test]
    fn data_after_done_is_an_error() {
        let mut hs = ClientHandshake::new(PASSWORD, false).unwrap();
        hs.feed(&pre_tls_server_bytes()).unwrap();
        hs.tls_established().unwrap();
        let mut bytes = vec![0, 0, 0, 0];
        bytes.extend_from_slice(&server_init_bytes());
        hs.feed(&bytes).unwrap();
        assert_eq!(fail(hs.feed(&[1])), HandshakeError::Finished);
    }

    #[test]
    fn password_rules() {
        assert!(matches!(
            ClientHandshake::new("", false),
            Err(HandshakeError::InvalidPassword)
        ));
        assert!(matches!(
            ClientHandshake::new(&"a".repeat(MAX_PASSWORD_BYTES + 1), false),
            Err(HandshakeError::InvalidPassword)
        ));
        assert!(matches!(
            ClientHandshake::new("ab\ncd", false),
            Err(HandshakeError::InvalidPassword)
        ));
    }

    #[test]
    fn debug_output_never_shows_the_password() {
        let hs = ClientHandshake::new(PASSWORD, false).unwrap();
        assert!(!format!("{hs:?}").contains(PASSWORD));
        let mut hs = hs;
        let actions = hs.feed(&pre_tls_server_bytes()).unwrap();
        let actions2 = hs.tls_established().unwrap();
        for a in actions.iter().chain(actions2.iter()) {
            assert!(!format!("{a:?}").contains(PASSWORD));
        }
    }
}
