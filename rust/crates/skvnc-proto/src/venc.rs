//! VeNCrypt (RFB security type 19, protocol 0.2) negotiation.
//!
//! Subtype numbers follow VeNCrypt 0.2: 256 Plain, 257 TLSNone, 258 TLSVnc,
//! 259 TLSPlain, 260 X509None, 261 X509Vnc, 262 X509Plain.
//!
//! SKVNC accepts only `X509Plain`. It is the only subtype that authenticates the
//! server's certificate, which ADR 0001 needs for fingerprint pinning. `TLSPlain`
//! uses anonymous TLS and is refused. The others have no authentication or use
//! DES (refused).

use crate::ParseError;
use std::fmt;

/// The VeNCrypt version SKVNC offers in reply to the server.
pub const CLIENT_VENCRYPT_VERSION: (u8, u8) = (0, 2);

/// VeNCrypt subtypes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VeNCryptSubtype {
    Plain,
    TlsNone,
    TlsVnc,
    TlsPlain,
    X509None,
    X509Vnc,
    X509Plain,
    /// Any other value. SKVNC does not negotiate it.
    Other(u32),
}

impl VeNCryptSubtype {
    pub fn from_wire(value: u32) -> Self {
        match value {
            256 => VeNCryptSubtype::Plain,
            257 => VeNCryptSubtype::TlsNone,
            258 => VeNCryptSubtype::TlsVnc,
            259 => VeNCryptSubtype::TlsPlain,
            260 => VeNCryptSubtype::X509None,
            261 => VeNCryptSubtype::X509Vnc,
            262 => VeNCryptSubtype::X509Plain,
            other => VeNCryptSubtype::Other(other),
        }
    }

    pub fn to_wire(self) -> u32 {
        match self {
            VeNCryptSubtype::Plain => 256,
            VeNCryptSubtype::TlsNone => 257,
            VeNCryptSubtype::TlsVnc => 258,
            VeNCryptSubtype::TlsPlain => 259,
            VeNCryptSubtype::X509None => 260,
            VeNCryptSubtype::X509Vnc => 261,
            VeNCryptSubtype::X509Plain => 262,
            VeNCryptSubtype::Other(other) => other,
        }
    }
}

/// Why VeNCrypt negotiation cannot continue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VeNCryptError {
    /// The server only speaks a VeNCrypt version older than 0.2.
    UnsupportedVersion { major: u8, minor: u8 },
    /// The server refused the version or subtype.
    ServerRefused,
    /// The server offered no subtype SKVNC accepts.
    NoAcceptableSubtype,
}

impl fmt::Display for VeNCryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VeNCryptError::UnsupportedVersion { major, minor } => {
                write!(
                    f,
                    "server VeNCrypt version {major}.{minor} is older than 0.2"
                )
            }
            VeNCryptError::ServerRefused => write!(f, "server refused VeNCrypt negotiation"),
            VeNCryptError::NoAcceptableSubtype => write!(
                f,
                "server offered no acceptable VeNCrypt subtype (X509Plain required)"
            ),
        }
    }
}

impl std::error::Error for VeNCryptError {}

/// Parses the server's VeNCrypt version (two bytes: major, minor).
/// Returns the version and the bytes consumed.
pub fn parse_server_version(buf: &[u8]) -> Result<((u8, u8), usize), ParseError> {
    if buf.len() < 2 {
        return Err(ParseError::Incomplete);
    }
    Ok(((buf[0], buf[1]), 2))
}

/// Checks that the server's version is 0.2 or newer.
pub fn check_server_version(major: u8, minor: u8) -> Result<(), VeNCryptError> {
    if (major, minor) < (0, 2) {
        return Err(VeNCryptError::UnsupportedVersion { major, minor });
    }
    Ok(())
}

/// Encodes SKVNC's version reply (0.2).
pub fn encode_client_version() -> [u8; 2] {
    [CLIENT_VENCRYPT_VERSION.0, CLIENT_VENCRYPT_VERSION.1]
}

/// Parses the server's one-byte version acknowledgement (0 = accepted).
pub fn parse_version_ack(buf: &[u8]) -> Result<usize, VeNCryptError> {
    match buf.first() {
        None => Err(VeNCryptError::ServerRefused),
        Some(0) => Ok(1),
        Some(_) => Err(VeNCryptError::ServerRefused),
    }
}

/// Parses the server's subtype list: a count byte, then that many big-endian u32 values.
///
/// A count of zero means the server refused. The count is one byte, so at most
/// 255 subtypes are read.
pub fn parse_subtype_list(buf: &[u8]) -> Result<(Vec<VeNCryptSubtype>, usize), ParseError> {
    let count = usize::from(*buf.first().ok_or(ParseError::Incomplete)?);
    if count == 0 {
        return Err(ParseError::Malformed("server offered no VeNCrypt subtypes"));
    }
    let end = 1 + 4 * count;
    if buf.len() < end {
        return Err(ParseError::Incomplete);
    }
    let subtypes = buf[1..end]
        .chunks_exact(4)
        .map(|c| VeNCryptSubtype::from_wire(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
        .collect();
    Ok((subtypes, end))
}

/// Chooses the subtype to use. Only `X509Plain` is accepted.
pub fn select_subtype(offered: &[VeNCryptSubtype]) -> Result<VeNCryptSubtype, VeNCryptError> {
    if offered.contains(&VeNCryptSubtype::X509Plain) {
        Ok(VeNCryptSubtype::X509Plain)
    } else {
        Err(VeNCryptError::NoAcceptableSubtype)
    }
}

/// Encodes the chosen subtype (big-endian u32).
pub fn encode_subtype_choice(subtype: VeNCryptSubtype) -> [u8; 4] {
    subtype.to_wire().to_be_bytes()
}

/// Parses the server's one-byte subtype acknowledgement (0 = accepted).
pub fn parse_subtype_ack(buf: &[u8]) -> Result<usize, VeNCryptError> {
    parse_version_ack(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtype_numbers_match_spec() {
        assert_eq!(VeNCryptSubtype::from_wire(262), VeNCryptSubtype::X509Plain);
        assert_eq!(VeNCryptSubtype::from_wire(259), VeNCryptSubtype::TlsPlain);
        assert_eq!(VeNCryptSubtype::from_wire(256), VeNCryptSubtype::Plain);
    }

    #[test]
    fn subtype_wire_round_trip() {
        for v in 0u32..=600 {
            assert_eq!(VeNCryptSubtype::from_wire(v).to_wire(), v);
        }
    }

    #[test]
    fn version_rules() {
        assert_eq!(parse_server_version(&[0, 2]).unwrap(), ((0, 2), 2));
        assert_eq!(parse_server_version(&[0]), Err(ParseError::Incomplete));
        assert!(check_server_version(0, 2).is_ok());
        assert!(check_server_version(1, 0).is_ok());
        assert_eq!(
            check_server_version(0, 1),
            Err(VeNCryptError::UnsupportedVersion { major: 0, minor: 1 })
        );
        assert_eq!(encode_client_version(), [0, 2]);
    }

    #[test]
    fn ack_bytes() {
        assert_eq!(parse_version_ack(&[0]), Ok(1));
        assert_eq!(parse_version_ack(&[1]), Err(VeNCryptError::ServerRefused));
        assert_eq!(parse_version_ack(&[]), Err(VeNCryptError::ServerRefused));
    }

    #[test]
    fn parses_subtype_list() {
        let mut buf = vec![2];
        buf.extend_from_slice(&259u32.to_be_bytes());
        buf.extend_from_slice(&262u32.to_be_bytes());
        let (list, n) = parse_subtype_list(&buf).unwrap();
        assert_eq!(
            list,
            vec![VeNCryptSubtype::TlsPlain, VeNCryptSubtype::X509Plain]
        );
        assert_eq!(n, 9);
    }

    #[test]
    fn subtype_list_errors() {
        assert!(matches!(
            parse_subtype_list(&[0]),
            Err(ParseError::Malformed(_))
        ));
        assert_eq!(parse_subtype_list(&[]), Err(ParseError::Incomplete));
        assert_eq!(parse_subtype_list(&[1, 0, 0]), Err(ParseError::Incomplete));
    }

    #[test]
    fn selects_only_x509_plain() {
        assert_eq!(
            select_subtype(&[VeNCryptSubtype::TlsPlain, VeNCryptSubtype::X509Plain]),
            Ok(VeNCryptSubtype::X509Plain)
        );
        for refused in [
            VeNCryptSubtype::Plain,
            VeNCryptSubtype::TlsNone,
            VeNCryptSubtype::TlsVnc,
            VeNCryptSubtype::TlsPlain,
            VeNCryptSubtype::X509None,
            VeNCryptSubtype::X509Vnc,
        ] {
            assert_eq!(
                select_subtype(&[refused]),
                Err(VeNCryptError::NoAcceptableSubtype),
                "{refused:?} must be refused"
            );
        }
    }

    #[test]
    fn encodes_choice_big_endian() {
        assert_eq!(
            encode_subtype_choice(VeNCryptSubtype::X509Plain),
            [0, 0, 1, 6]
        );
    }
}
