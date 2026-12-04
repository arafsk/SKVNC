use crate::ParseError;

/// Length of the RFB protocol version string, including the trailing newline.
pub const PROTOCOL_VERSION_LEN: usize = 12;

/// An RFB protocol version, for example 3.8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    /// The only version SKVNC speaks. Older versions lack the security
    /// negotiation that ADR 0001 relies on, so they are rejected.
    pub const RFB_3_8: ProtocolVersion = ProtocolVersion { major: 3, minor: 8 };
}

/// Parses the 12-byte `RFB xxx.yyy\n` greeting. Only RFB 3.8 is accepted.
///
/// Returns the version and the number of bytes consumed (always 12 on success).
/// A prefix that already disagrees with `RFB ` fails immediately instead of
/// waiting for more bytes.
pub fn parse_protocol_version(buf: &[u8]) -> Result<(ProtocolVersion, usize), ParseError> {
    let prefix_len = buf.len().min(4);
    if buf[..prefix_len] != b"RFB "[..prefix_len] {
        return Err(ParseError::Malformed("missing RFB prefix"));
    }
    if buf.len() < PROTOCOL_VERSION_LEN {
        return Err(ParseError::Incomplete);
    }
    let msg = &buf[..PROTOCOL_VERSION_LEN];
    if msg[7] != b'.' || msg[11] != b'\n' {
        return Err(ParseError::Malformed("bad version layout"));
    }
    let major = parse_digits(&msg[4..7])?;
    let minor = parse_digits(&msg[8..11])?;
    let version = ProtocolVersion { major, minor };
    if version != ProtocolVersion::RFB_3_8 {
        return Err(ParseError::Malformed("unsupported RFB version"));
    }
    Ok((version, PROTOCOL_VERSION_LEN))
}

/// Parses exactly three ASCII digits into a `u16`. Never panics.
fn parse_digits(bytes: &[u8]) -> Result<u16, ParseError> {
    let mut value: u16 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ParseError::Malformed("non-digit in version"));
        }
        value = value * 10 + u16::from(b - b'0');
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_rfb_3_8() {
        let (v, n) = parse_protocol_version(b"RFB 003.008\n").unwrap();
        assert_eq!(v, ProtocolVersion::RFB_3_8);
        assert_eq!(n, PROTOCOL_VERSION_LEN);
    }

    #[test]
    fn incomplete_when_short() {
        assert_eq!(
            parse_protocol_version(b"RFB 003."),
            Err(ParseError::Incomplete)
        );
        assert_eq!(parse_protocol_version(b""), Err(ParseError::Incomplete));
    }

    #[test]
    fn rejects_bad_prefix_early() {
        assert!(matches!(
            parse_protocol_version(b"HTTP/1.1"),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_older_and_newer_versions() {
        assert!(parse_protocol_version(b"RFB 003.003\n").is_err());
        assert!(parse_protocol_version(b"RFB 003.007\n").is_err());
        assert!(parse_protocol_version(b"RFB 004.000\n").is_err());
    }

    #[test]
    fn rejects_non_digits_and_bad_terminator() {
        assert!(parse_protocol_version(b"RFB 0a3.008\n").is_err());
        assert!(parse_protocol_version(b"RFB 003.008X").is_err());
        assert!(parse_protocol_version(b"RFB 003x008\n").is_err());
    }
}
