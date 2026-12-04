use crate::ParseError;

/// Longest failure reason the server may send. Anything longer is rejected
/// before allocation.
pub const MAX_REASON_LEN: usize = 256;

/// RFB security types relevant to SKVNC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityType {
    /// Type 1. No authentication. Rejected (ADR 0001).
    None,
    /// Type 2. DES challenge-response. Rejected (ADR 0001).
    VncAuth,
    /// Type 19. VeNCrypt, which negotiates TLS before authentication.
    VeNCrypt,
    /// Any other type. SKVNC does not negotiate it.
    Other(u8),
}

impl SecurityType {
    pub fn from_wire(byte: u8) -> Self {
        match byte {
            1 => SecurityType::None,
            2 => SecurityType::VncAuth,
            19 => SecurityType::VeNCrypt,
            other => SecurityType::Other(other),
        }
    }

    pub fn to_wire(self) -> u8 {
        match self {
            SecurityType::None => 1,
            SecurityType::VncAuth => 2,
            SecurityType::VeNCrypt => 19,
            SecurityType::Other(other) => other,
        }
    }
}

/// The server's security message (RFC 6143 section 7.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityList {
    /// The server offered one or more security types.
    Offered(Vec<SecurityType>),
    /// The server refused the connection and gave a reason.
    Failed(String),
}

/// Parses the server's security message.
///
/// Returns the parsed list and the number of bytes consumed.
pub fn parse_security_list(buf: &[u8]) -> Result<(SecurityList, usize), ParseError> {
    let count = usize::from(*buf.first().ok_or(ParseError::Incomplete)?);
    if count == 0 {
        if buf.len() < 5 {
            return Err(ParseError::Incomplete);
        }
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if len > MAX_REASON_LEN {
            return Err(ParseError::Malformed("failure reason too long"));
        }
        let end = 5 + len;
        if buf.len() < end {
            return Err(ParseError::Incomplete);
        }
        let reason = String::from_utf8_lossy(&buf[5..end]).into_owned();
        return Ok((SecurityList::Failed(reason), end));
    }
    let end = 1 + count;
    if buf.len() < end {
        return Err(ParseError::Incomplete);
    }
    let types = buf[1..end]
        .iter()
        .map(|&b| SecurityType::from_wire(b))
        .collect();
    Ok((SecurityList::Offered(types), end))
}

/// Why SKVNC cannot continue with the server's offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityError {
    /// The server refused the connection.
    ServerRefused(String),
    /// The server did not offer VeNCrypt. Only None or VNC auth (or nothing
    /// SKVNC understands) were offered, and both are rejected by ADR 0001.
    NoTlsOffered,
}

impl std::fmt::Display for SecurityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityError::ServerRefused(reason) => write!(f, "server refused: {reason}"),
            SecurityError::NoTlsOffered => {
                write!(
                    f,
                    "server did not offer TLS (VeNCrypt); refusing insecure auth"
                )
            }
        }
    }
}

impl std::error::Error for SecurityError {}

/// Chooses the security type to use from the server's offer.
///
/// SKVNC selects VeNCrypt only. It never selects `None` or `VncAuth`, even if
/// the server offers them.
pub fn select_security(list: &SecurityList) -> Result<SecurityType, SecurityError> {
    match list {
        SecurityList::Failed(reason) => Err(SecurityError::ServerRefused(reason.clone())),
        SecurityList::Offered(types) => {
            if types.contains(&SecurityType::VeNCrypt) {
                Ok(SecurityType::VeNCrypt)
            } else {
                Err(SecurityError::NoTlsOffered)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_offer() {
        let (list, n) = parse_security_list(&[2, 1, 19]).unwrap();
        assert_eq!(
            list,
            SecurityList::Offered(vec![SecurityType::None, SecurityType::VeNCrypt])
        );
        assert_eq!(n, 3);
    }

    #[test]
    fn parses_failure_reason() {
        let mut buf = vec![0];
        buf.extend_from_slice(&5u32.to_be_bytes());
        buf.extend_from_slice(b"nope!");
        let (list, n) = parse_security_list(&buf).unwrap();
        assert_eq!(list, SecurityList::Failed("nope!".into()));
        assert_eq!(n, buf.len());
    }

    #[test]
    fn rejects_oversized_reason_before_reading_it() {
        let mut buf = vec![0];
        buf.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            parse_security_list(&buf),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn incomplete_offer_and_reason() {
        assert_eq!(parse_security_list(&[]), Err(ParseError::Incomplete));
        assert_eq!(parse_security_list(&[3, 1]), Err(ParseError::Incomplete));
        assert_eq!(parse_security_list(&[0, 0, 0]), Err(ParseError::Incomplete));
    }

    #[test]
    fn selects_venicrypt_when_offered() {
        let list = SecurityList::Offered(vec![SecurityType::None, SecurityType::VeNCrypt]);
        assert_eq!(select_security(&list), Ok(SecurityType::VeNCrypt));
    }

    #[test]
    fn refuses_none_and_vnc_auth() {
        let list = SecurityList::Offered(vec![SecurityType::None, SecurityType::VncAuth]);
        assert_eq!(select_security(&list), Err(SecurityError::NoTlsOffered));
    }

    #[test]
    fn surfaces_server_refusal() {
        let list = SecurityList::Failed("busy".into());
        assert_eq!(
            select_security(&list),
            Err(SecurityError::ServerRefused("busy".into()))
        );
    }

    #[test]
    fn wire_round_trip() {
        for b in 0u8..=255 {
            assert_eq!(SecurityType::from_wire(b).to_wire(), b);
        }
    }
}
