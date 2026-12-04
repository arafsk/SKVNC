//! RFB ClientInit and ServerInit messages (RFC 6143 sections 7.3.1 and 7.3.2).
//!
//! Every width, height, name length, and pixel format is checked before it is
//! used. SKVNC supports true-colour pixel formats only. Colour-map formats are
//! refused.

use crate::ParseError;

/// Largest accepted framebuffer width or height, in pixels.
pub const MAX_DIMENSION: u16 = 16_384;
/// Largest accepted framebuffer size, in bytes (width * height * bytes per pixel).
pub const MAX_FRAMEBUFFER_BYTES: u64 = 128 * 1024 * 1024;
/// Longest accepted desktop name, in bytes.
pub const MAX_NAME_LEN: usize = 1024;
/// Size of the encoded pixel format.
pub const PIXEL_FORMAT_LEN: usize = 16;

/// Encodes ClientInit. `shared` means other clients may stay connected.
pub fn encode_client_init(shared: bool) -> [u8; 1] {
    [u8::from(shared)]
}

/// RFB pixel format (RFC 6143 section 7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelFormat {
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

/// The server's ServerInit message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInit {
    pub width: u16,
    pub height: u16,
    pub pixel_format: PixelFormat,
    pub name: String,
}

/// Parses and checks a 16-byte pixel format.
pub fn parse_pixel_format(buf: &[u8]) -> Result<PixelFormat, ParseError> {
    if buf.len() < PIXEL_FORMAT_LEN {
        return Err(ParseError::Incomplete);
    }
    let bits_per_pixel = buf[0];
    let depth = buf[1];
    let big_endian = buf[2] != 0;
    let true_colour = buf[3] != 0;
    let red_max = u16::from_be_bytes([buf[4], buf[5]]);
    let green_max = u16::from_be_bytes([buf[6], buf[7]]);
    let blue_max = u16::from_be_bytes([buf[8], buf[9]]);
    let (red_shift, green_shift, blue_shift) = (buf[10], buf[11], buf[12]);
    // buf[13..16] is padding and is ignored.

    if !matches!(bits_per_pixel, 8 | 16 | 32) {
        return Err(ParseError::Malformed("bits per pixel must be 8, 16 or 32"));
    }
    if depth == 0 || depth > bits_per_pixel {
        return Err(ParseError::Malformed(
            "depth must be between 1 and bits per pixel",
        ));
    }
    if !true_colour {
        return Err(ParseError::Malformed(
            "colour-map pixel formats are not supported",
        ));
    }
    let maxes = [red_max, green_max, blue_max];
    for max in maxes {
        // A valid max is 2^k - 1 with k >= 1, and must fit in `depth` bits.
        let valid = max != 0 && (max & (max + 1)) == 0 && u32::from(max) < (1u32 << depth);
        if !valid {
            return Err(ParseError::Malformed("invalid colour maximum"));
        }
    }
    let total_bits: u32 = maxes.iter().map(|m| m.count_ones()).sum();
    if total_bits > u32::from(depth) {
        return Err(ParseError::Malformed("colour channels exceed depth"));
    }
    for shift in [red_shift, green_shift, blue_shift] {
        if shift >= bits_per_pixel {
            return Err(ParseError::Malformed("colour shift outside pixel"));
        }
    }

    Ok(PixelFormat {
        bits_per_pixel,
        depth,
        big_endian,
        red_max,
        green_max,
        blue_max,
        red_shift,
        green_shift,
        blue_shift,
    })
}

/// Parses ServerInit. Returns the message and the bytes consumed.
pub fn parse_server_init(buf: &[u8]) -> Result<(ServerInit, usize), ParseError> {
    const HEADER_LEN: usize = 4 + PIXEL_FORMAT_LEN + 4;
    if buf.len() < HEADER_LEN {
        return Err(ParseError::Incomplete);
    }
    let width = u16::from_be_bytes([buf[0], buf[1]]);
    let height = u16::from_be_bytes([buf[2], buf[3]]);
    let pixel_format = parse_pixel_format(&buf[4..4 + PIXEL_FORMAT_LEN])?;

    if width == 0 || height == 0 {
        return Err(ParseError::Malformed("zero framebuffer dimension"));
    }
    if width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(ParseError::Malformed("framebuffer dimension too large"));
    }
    let bytes_per_pixel = u64::from(pixel_format.bits_per_pixel / 8);
    let fb_bytes = u64::from(width) * u64::from(height) * bytes_per_pixel;
    if fb_bytes > MAX_FRAMEBUFFER_BYTES {
        return Err(ParseError::Malformed("framebuffer too large"));
    }

    let name_len_at = 4 + PIXEL_FORMAT_LEN;
    let name_len = u32::from_be_bytes([
        buf[name_len_at],
        buf[name_len_at + 1],
        buf[name_len_at + 2],
        buf[name_len_at + 3],
    ]) as usize;
    // Check the length before waiting for the bytes, so a huge value fails fast.
    if name_len > MAX_NAME_LEN {
        return Err(ParseError::Malformed("desktop name too long"));
    }
    let end = HEADER_LEN + name_len;
    if buf.len() < end {
        return Err(ParseError::Incomplete);
    }
    let name = String::from_utf8_lossy(&buf[HEADER_LEN..end]).into_owned();

    Ok((
        ServerInit {
            width,
            height,
            pixel_format,
            name,
        },
        end,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A standard 32-bpp true-colour format: 8-bit channels, RGB order.
    fn pf_bytes() -> [u8; 16] {
        [
            32, 24, 0, 1, // bpp, depth, big-endian, true-colour
            0, 255, 0, 255, 0, 255, // red/green/blue max
            16, 8, 0, // shifts
            0, 0, 0, // padding
        ]
    }

    fn server_init(width: u16, height: u16, name: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&width.to_be_bytes());
        v.extend_from_slice(&height.to_be_bytes());
        v.extend_from_slice(&pf_bytes());
        v.extend_from_slice(&(name.len() as u32).to_be_bytes());
        v.extend_from_slice(name);
        v
    }

    #[test]
    fn client_init_encoding() {
        assert_eq!(encode_client_init(true), [1]);
        assert_eq!(encode_client_init(false), [0]);
    }

    #[test]
    fn parses_valid_server_init() {
        let buf = server_init(1920, 1080, b"desk");
        let (si, n) = parse_server_init(&buf).unwrap();
        assert_eq!((si.width, si.height), (1920, 1080));
        assert_eq!(si.name, "desk");
        assert_eq!(si.pixel_format.bits_per_pixel, 32);
        assert_eq!(n, buf.len());
    }

    #[test]
    fn incomplete_until_name_arrives() {
        let buf = server_init(10, 10, b"abcdef");
        assert_eq!(
            parse_server_init(&buf[..buf.len() - 1]),
            Err(ParseError::Incomplete)
        );
        assert_eq!(parse_server_init(&buf[..10]), Err(ParseError::Incomplete));
    }

    #[test]
    fn rejects_zero_and_oversized_dimensions() {
        assert!(matches!(
            parse_server_init(&server_init(0, 10, b"")),
            Err(ParseError::Malformed(_))
        ));
        assert!(matches!(
            parse_server_init(&server_init(MAX_DIMENSION + 1, 10, b"")),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_framebuffer_over_byte_limit() {
        // 16384 * 16384 * 4 bytes = 1 GiB, which is above the 128 MiB limit.
        assert!(matches!(
            parse_server_init(&server_init(MAX_DIMENSION, MAX_DIMENSION, b"")),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_name_length_before_reading_it() {
        let mut buf = server_init(10, 10, b"");
        let at = 4 + PIXEL_FORMAT_LEN;
        buf[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            parse_server_init(&buf),
            Err(ParseError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_bad_pixel_formats() {
        let mut bad_bpp = pf_bytes();
        bad_bpp[0] = 24;
        assert!(parse_pixel_format(&bad_bpp).is_err());

        let mut colour_map = pf_bytes();
        colour_map[3] = 0;
        assert!(parse_pixel_format(&colour_map).is_err());

        let mut bad_max = pf_bytes();
        bad_max[5] = 0xFE; // red max 254 is not 2^k - 1
        assert!(parse_pixel_format(&bad_max).is_err());

        let mut bad_shift = pf_bytes();
        bad_shift[10] = 32; // shift >= bits per pixel
        assert!(parse_pixel_format(&bad_shift).is_err());

        let mut too_many_bits = pf_bytes();
        too_many_bits[1] = 8; // depth 8 cannot hold three 8-bit channels
        assert!(parse_pixel_format(&too_many_bits).is_err());
    }

    #[test]
    fn accepts_16_bit_rgb565() {
        let pf = [
            16, 16, 0, 1, //
            0, 31, 0, 63, 0, 31, //
            11, 5, 0, //
            0, 0, 0,
        ];
        assert!(parse_pixel_format(&pf).is_ok());
    }
}
