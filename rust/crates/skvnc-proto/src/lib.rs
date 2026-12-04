//! RFB 3.8 wire-format parsing (RFC 6143) for SKVNC.
//!
//! Every function here works on a byte slice and returns the number of bytes
//! it consumed. Nothing here opens sockets, reads clocks, or touches the screen.
//! Every length read from the wire is checked before it is used.
//!
//! See `docs/adr/0001-protocol-rfb-over-tls.md`.

#![forbid(unsafe_code)]

mod client;
mod init;
mod security;
mod server_msgs;
mod venc;
mod version;

pub use client::{Action, ClientHandshake, HandshakeError, FIXED_USERNAME, MAX_PASSWORD_BYTES};
pub use init::{
    encode_client_init, parse_pixel_format, parse_server_init, PixelFormat, ServerInit,
    MAX_DIMENSION, MAX_FRAMEBUFFER_BYTES, MAX_NAME_LEN, PIXEL_FORMAT_LEN,
};
pub use security::{
    parse_security_list, select_security, SecurityError, SecurityList, SecurityType, MAX_REASON_LEN,
};
pub use server_msgs::{
    convert_from_server_format, encode_framebuffer_update, encode_pixel_format,
    encode_security_list, encode_security_list_refusal, encode_security_result, encode_server_init,
    encode_venc_subtypes, parse_client_message, parse_plain_auth, ClientMessage, RawRect,
    MAX_CUT_TEXT_BYTES, MAX_ENCODINGS, MAX_PASSWORD_WIRE_BYTES, MAX_USERNAME_BYTES,
    SERVER_PIXEL_FORMAT, SERVER_RFB_VERSION,
};
pub use venc::{
    check_server_version, encode_client_version, encode_subtype_choice, parse_server_version,
    parse_subtype_ack, parse_subtype_list, parse_version_ack, select_subtype, VeNCryptError,
    VeNCryptSubtype, CLIENT_VENCRYPT_VERSION,
};
pub use version::{parse_protocol_version, ProtocolVersion, PROTOCOL_VERSION_LEN};

/// Errors from parsing untrusted input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// More bytes are needed before the message can be decided.
    Incomplete,
    /// The bytes do not form a valid or supported message.
    Malformed(&'static str),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::Incomplete => write!(f, "incomplete message"),
            ParseError::Malformed(why) => write!(f, "malformed message: {why}"),
        }
    }
}

impl std::error::Error for ParseError {}
