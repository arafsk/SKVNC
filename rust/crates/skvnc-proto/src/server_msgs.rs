//! Server-side RFB messages: encoding, client-message parsing, pixel conversion,
//! and VeNCrypt Plain credential parsing. Sans-I/O, same style as the client parts.

use crate::init::{parse_pixel_format, PixelFormat, MAX_NAME_LEN, PIXEL_FORMAT_LEN};
use crate::security::MAX_REASON_LEN;
use crate::ParseError;
use zeroize::Zeroizing;

/// The RFB version SKVNC offers.
pub const SERVER_RFB_VERSION: &[u8; 12] = b"RFB 003.008\n";
/// Largest username accepted in VeNCrypt Plain auth, in bytes.
pub const MAX_USERNAME_BYTES: usize = 256;
/// Largest password accepted in VeNCrypt Plain auth, in bytes.
pub const MAX_PASSWORD_WIRE_BYTES: usize = 128;
/// Largest ClientCutText message accepted, in bytes. Larger text is refused.
pub const MAX_CUT_TEXT_BYTES: usize = 64 * 1024;
/// Most encodings accepted in one SetEncodings message.
pub const MAX_ENCODINGS: usize = 1024;

/// The pixel format SKVNC uses for frames it sends. 32 bpp, 8 bits per channel.
/// In memory the bytes are B, G, R, unused, which matches an X11 LSB-first 32-bpp image.
pub const SERVER_PIXEL_FORMAT: PixelFormat = PixelFormat {
    bits_per_pixel: 32,
    depth: 24,
    big_endian: false,
    red_max: 255,
    green_max: 255,
    blue_max: 255,
    red_shift: 16,
    green_shift: 8,
    blue_shift: 0,
};

/// Encodes a pixel format as 16 bytes.
pub fn encode_pixel_format(pf: &PixelFormat) -> [u8; PIXEL_FORMAT_LEN] {
    let mut b = [0u8; PIXEL_FORMAT_LEN];
    b[0] = pf.bits_per_pixel;
    b[1] = pf.depth;
    b[2] = u8::from(pf.big_endian);
    b[3] = 1; // true colour
    b[4..6].copy_from_slice(&pf.red_max.to_be_bytes());
    b[6..8].copy_from_slice(&pf.green_max.to_be_bytes());
    b[8..10].copy_from_slice(&pf.blue_max.to_be_bytes());
    b[10] = pf.red_shift;
    b[11] = pf.green_shift;
    b[12] = pf.blue_shift;
    b
}

/// Encodes the server's security type list: a count, then one byte per type.
pub fn encode_security_list(types: &[u8]) -> Vec<u8> {
    let mut v = vec![types.len() as u8];
    v.extend_from_slice(types);
    v
}

/// Encodes a refusal at the security-list step: count 0, then a reason.
pub fn encode_security_list_refusal(reason: &str) -> Vec<u8> {
    let reason = truncate(reason, MAX_REASON_LEN);
    let mut v = vec![0u8];
    v.extend_from_slice(&(reason.len() as u32).to_be_bytes());
    v.extend_from_slice(reason);
    v
}

/// Encodes the SecurityResult message. `None` means success. `Some(reason)` means failure.
pub fn encode_security_result(failure: Option<&str>) -> Vec<u8> {
    match failure {
        None => vec![0, 0, 0, 0],
        Some(reason) => {
            let reason = truncate(reason, MAX_REASON_LEN);
            let mut v = vec![0, 0, 0, 1];
            v.extend_from_slice(&(reason.len() as u32).to_be_bytes());
            v.extend_from_slice(reason);
            v
        }
    }
}

/// Encodes the VeNCrypt subtype list: a count, then big-endian u32 values.
pub fn encode_venc_subtypes(subtypes: &[u32]) -> Vec<u8> {
    let mut v = vec![subtypes.len() as u8];
    for s in subtypes {
        v.extend_from_slice(&s.to_be_bytes());
    }
    v
}

/// Encodes ServerInit. The name is cut to `MAX_NAME_LEN` bytes.
pub fn encode_server_init(width: u16, height: u16, pf: &PixelFormat, name: &str) -> Vec<u8> {
    let name = truncate(name, MAX_NAME_LEN);
    let mut v = Vec::with_capacity(24 + name.len());
    v.extend_from_slice(&width.to_be_bytes());
    v.extend_from_slice(&height.to_be_bytes());
    v.extend_from_slice(&encode_pixel_format(pf));
    v.extend_from_slice(&(name.len() as u32).to_be_bytes());
    v.extend_from_slice(name);
    v
}

/// One rectangle of raw pixels for a FramebufferUpdate.
pub struct RawRect<'a> {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    /// Pixel bytes in the client's negotiated format, row by row.
    pub pixels: &'a [u8],
}

/// Encodes a FramebufferUpdate that uses the Raw encoding (0) for every rectangle.
pub fn encode_framebuffer_update(rects: &[RawRect<'_>]) -> Vec<u8> {
    let total: usize = rects.iter().map(|r| 12 + r.pixels.len()).sum();
    let mut v = Vec::with_capacity(4 + total);
    v.push(0); // message type
    v.push(0); // padding
    v.extend_from_slice(&(rects.len() as u16).to_be_bytes());
    for r in rects {
        v.extend_from_slice(&r.x.to_be_bytes());
        v.extend_from_slice(&r.y.to_be_bytes());
        v.extend_from_slice(&r.width.to_be_bytes());
        v.extend_from_slice(&r.height.to_be_bytes());
        v.extend_from_slice(&0i32.to_be_bytes()); // Raw
        v.extend_from_slice(r.pixels);
    }
    v
}

/// Messages a client can send to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMessage {
    SetPixelFormat(PixelFormat),
    SetEncodings(Vec<i32>),
    FramebufferUpdateRequest {
        incremental: bool,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    },
    KeyEvent {
        down: bool,
        keysym: u32,
    },
    PointerEvent {
        button_mask: u8,
        x: u16,
        y: u16,
    },
    /// Clipboard text. The bytes are not used by SKVNC yet.
    ClientCutText(Vec<u8>),
}

/// Parses one client message. Returns it and the bytes consumed.
pub fn parse_client_message(buf: &[u8]) -> Result<(ClientMessage, usize), ParseError> {
    let kind = *buf.first().ok_or(ParseError::Incomplete)?;
    match kind {
        0 => {
            need(buf, 20)?;
            let pf = parse_pixel_format(&buf[4..20])?;
            Ok((ClientMessage::SetPixelFormat(pf), 20))
        }
        2 => {
            need(buf, 4)?;
            let count = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if count > MAX_ENCODINGS {
                return Err(ParseError::Malformed("too many encodings"));
            }
            let end = 4 + 4 * count;
            need(buf, end)?;
            let encodings = buf[4..end]
                .chunks_exact(4)
                .map(|c| i32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            Ok((ClientMessage::SetEncodings(encodings), end))
        }
        3 => {
            need(buf, 10)?;
            Ok((
                ClientMessage::FramebufferUpdateRequest {
                    incremental: buf[1] != 0,
                    x: be16(buf, 2),
                    y: be16(buf, 4),
                    width: be16(buf, 6),
                    height: be16(buf, 8),
                },
                10,
            ))
        }
        4 => {
            need(buf, 8)?;
            Ok((
                ClientMessage::KeyEvent {
                    down: buf[1] != 0,
                    keysym: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
                },
                8,
            ))
        }
        5 => {
            need(buf, 6)?;
            Ok((
                ClientMessage::PointerEvent {
                    button_mask: buf[1],
                    x: be16(buf, 2),
                    y: be16(buf, 4),
                },
                6,
            ))
        }
        6 => {
            need(buf, 8)?;
            let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
            if len > MAX_CUT_TEXT_BYTES {
                return Err(ParseError::Malformed("clipboard text too large"));
            }
            let end = 8 + len;
            need(buf, end)?;
            Ok((ClientMessage::ClientCutText(buf[8..end].to_vec()), end))
        }
        _ => Err(ParseError::Malformed("unknown client message type")),
    }
}

/// Username, password, and bytes consumed, as returned by `parse_plain_auth`.
pub type PlainAuth = (Vec<u8>, Zeroizing<Vec<u8>>, usize);

/// Parses VeNCrypt Plain credentials: u32 username length, u32 password length,
/// username bytes, password bytes. Lengths are checked before any data is read.
pub fn parse_plain_auth(buf: &[u8]) -> Result<PlainAuth, ParseError> {
    need(buf, 8)?;
    let ulen = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let plen = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if ulen > MAX_USERNAME_BYTES || plen > MAX_PASSWORD_WIRE_BYTES {
        return Err(ParseError::Malformed("credentials too long"));
    }
    let end = 8 + ulen + plen;
    need(buf, end)?;
    let username = buf[8..8 + ulen].to_vec();
    let password = Zeroizing::new(buf[8 + ulen..end].to_vec());
    Ok((username, password, end))
}

/// Converts server-native pixels (4 bytes each, B G R X) into the client's format.
///
/// The fast path returns the input unchanged when the client asked for
/// `SERVER_PIXEL_FORMAT`. Channel values are scaled to the client's maxima.
pub fn convert_from_server_format(src: &[u8], dst: &PixelFormat) -> Result<Vec<u8>, ParseError> {
    if src.len() % 4 != 0 {
        return Err(ParseError::Malformed(
            "pixel data is not a multiple of 4 bytes",
        ));
    }
    let bpp = usize::from(dst.bits_per_pixel / 8);
    let mut out = Vec::with_capacity(src.len() / 4 * bpp);
    for px in src.chunks_exact(4) {
        let (b, g, r) = (u32::from(px[0]), u32::from(px[1]), u32::from(px[2]));
        let sr = scale(r, dst.red_max);
        let sg = scale(g, dst.green_max);
        let sb = scale(b, dst.blue_max);
        let value = (sr << dst.red_shift) | (sg << dst.green_shift) | (sb << dst.blue_shift);
        if dst.big_endian {
            out.extend_from_slice(&value.to_be_bytes()[4 - bpp..]);
        } else {
            out.extend_from_slice(&value.to_le_bytes()[..bpp]);
        }
    }
    Ok(out)
}

fn scale(v: u32, max: u16) -> u32 {
    (v * u32::from(max) + 127) / 255
}

fn need(buf: &[u8], n: usize) -> Result<(), ParseError> {
    if buf.len() < n {
        Err(ParseError::Incomplete)
    } else {
        Ok(())
    }
}

fn be16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

/// Cuts a string to at most `max` bytes, on a character boundary.
fn truncate(s: &str, max: usize) -> &[u8] {
    if s.len() <= max {
        return s.as_bytes();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s.as_bytes()[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::parse_server_init;

    #[test]
    fn server_init_round_trips_through_client_parser() {
        let bytes = encode_server_init(1280, 720, &SERVER_PIXEL_FORMAT, "SKVNC");
        let (init, n) = parse_server_init(&bytes).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!((init.width, init.height), (1280, 720));
        assert_eq!(init.name, "SKVNC");
        assert_eq!(init.pixel_format, SERVER_PIXEL_FORMAT);
    }

    #[test]
    fn pixel_format_round_trip() {
        let bytes = encode_pixel_format(&SERVER_PIXEL_FORMAT);
        assert_eq!(parse_pixel_format(&bytes).unwrap(), SERVER_PIXEL_FORMAT);
    }

    #[test]
    fn security_result_encodings() {
        assert_eq!(encode_security_result(None), vec![0, 0, 0, 0]);
        let fail = encode_security_result(Some("no"));
        assert_eq!(fail, vec![0, 0, 0, 1, 0, 0, 0, 2, b'n', b'o']);
    }

    #[test]
    fn security_list_refusal_is_readable_by_client() {
        use crate::security::{parse_security_list, SecurityList};
        let bytes = encode_security_list_refusal("busy");
        let (list, _) = parse_security_list(&bytes).unwrap();
        assert_eq!(list, SecurityList::Failed("busy".into()));
    }

    #[test]
    fn framebuffer_update_layout() {
        let pixels = [1u8, 2, 3, 4];
        let msg = encode_framebuffer_update(&[RawRect {
            x: 1,
            y: 2,
            width: 1,
            height: 1,
            pixels: &pixels,
        }]);
        assert_eq!(&msg[0..4], &[0, 0, 0, 1]);
        assert_eq!(&msg[4..12], &[0, 1, 0, 2, 0, 1, 0, 1]);
        assert_eq!(&msg[12..16], &[0, 0, 0, 0]); // Raw
        assert_eq!(&msg[16..], &pixels);
    }

    #[test]
    fn parses_client_messages() {
        let (m, n) = parse_client_message(&[3, 1, 0, 5, 0, 6, 1, 0, 2, 0]).unwrap();
        assert_eq!(n, 10);
        assert_eq!(
            m,
            ClientMessage::FramebufferUpdateRequest {
                incremental: true,
                x: 5,
                y: 6,
                width: 256,
                height: 512
            }
        );

        let (m, n) = parse_client_message(&[2, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap();
        assert_eq!(n, 12);
        assert_eq!(m, ClientMessage::SetEncodings(vec![0, 1]));

        assert_eq!(
            parse_client_message(&[4, 1, 0, 0, 0, 0, 0, 0x61])
                .unwrap()
                .0,
            ClientMessage::KeyEvent {
                down: true,
                keysym: 0x61
            }
        );
    }

    #[test]
    fn client_message_limits_and_incomplete() {
        assert_eq!(
            parse_client_message(&[3, 0, 0]),
            Err(ParseError::Incomplete)
        );
        assert!(matches!(
            parse_client_message(&[99]),
            Err(ParseError::Malformed(_))
        ));
        let mut huge_encodings = vec![2, 0];
        huge_encodings.extend_from_slice(&u16::MAX.to_be_bytes());
        assert!(matches!(
            parse_client_message(&huge_encodings),
            Err(ParseError::Malformed(_))
        ));
        let mut huge_cut = vec![6, 0, 0, 0];
        huge_cut.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            parse_client_message(&huge_cut),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn plain_auth_parsing() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&5u32.to_be_bytes());
        buf.extend_from_slice(&3u32.to_be_bytes());
        buf.extend_from_slice(b"skvnc");
        buf.extend_from_slice(b"abc");
        let (user, pw, n) = parse_plain_auth(&buf).unwrap();
        assert_eq!(user, b"skvnc");
        assert_eq!(pw.as_slice(), b"abc");
        assert_eq!(n, buf.len());

        let mut too_long = Vec::new();
        too_long.extend_from_slice(&5u32.to_be_bytes());
        too_long.extend_from_slice(&(MAX_PASSWORD_WIRE_BYTES as u32 + 1).to_be_bytes());
        assert!(matches!(
            parse_plain_auth(&too_long),
            Err(ParseError::Malformed(_))
        ));
        assert_eq!(
            parse_plain_auth(&buf[..10]).err(),
            Some(ParseError::Incomplete)
        );
    }

    #[test]
    fn conversion_fast_path_and_rgb565() {
        // One white pixel and one pure red pixel, in server order B G R X.
        let src = [255u8, 255, 255, 0, 0, 0, 255, 0];
        let same = convert_from_server_format(&src, &SERVER_PIXEL_FORMAT).unwrap();
        assert_eq!(same, src.to_vec());

        let rgb565 = PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: false,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        };
        let out = convert_from_server_format(&src, &rgb565).unwrap();
        // White -> 0xFFFF. Red -> 0xF800. Little-endian bytes.
        assert_eq!(out, vec![0xFF, 0xFF, 0x00, 0xF8]);
    }

    #[test]
    fn conversion_rejects_partial_pixels() {
        assert!(convert_from_server_format(&[1, 2, 3], &SERVER_PIXEL_FORMAT).is_err());
    }
}
