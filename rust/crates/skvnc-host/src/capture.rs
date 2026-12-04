//! Screen capture on Linux X11 with `GetImage` on the root window.
//! Alpha limits: little-endian X servers, root depth 24 or 32, 32 bits per pixel.

use std::fmt;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ConnectionExt, ImageFormat, ImageOrder};
use x11rb::rust_connection::RustConnection;

/// Why capture failed.
#[derive(Debug)]
pub struct CaptureError(pub String);

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "screen capture failed: {}", self.0)
    }
}

impl std::error::Error for CaptureError {}

fn cap<E: fmt::Display>(e: E) -> CaptureError {
    CaptureError(e.to_string())
}

/// An open connection to the X display, with the root window's size.
pub struct Screen {
    conn: RustConnection,
    root: u32,
    pub width: u16,
    pub height: u16,
}

impl Screen {
    /// Connects to `$DISPLAY`.
    pub fn open() -> Result<Screen, CaptureError> {
        let (conn, screen_num) = x11rb::connect(None).map_err(cap)?;
        let setup = conn.setup();
        if setup.image_byte_order != ImageOrder::LSB_FIRST {
            return Err(CaptureError(
                "big-endian X servers are not supported in this alpha".into(),
            ));
        }
        let screen = setup
            .roots
            .get(screen_num)
            .ok_or_else(|| CaptureError("no screen".into()))?;
        if screen.root_depth != 24 && screen.root_depth != 32 {
            return Err(CaptureError(format!(
                "root depth {} is not supported (need 24 or 32)",
                screen.root_depth
            )));
        }
        Ok(Screen {
            root: screen.root,
            width: screen.width_in_pixels,
            height: screen.height_in_pixels,
            conn,
        })
    }

    /// Captures the whole screen as 32-bit B, G, R, X pixels, row by row.
    pub fn capture(&self) -> Result<Vec<u8>, CaptureError> {
        let reply = self
            .conn
            .get_image(
                ImageFormat::Z_PIXMAP,
                self.root,
                0,
                0,
                self.width,
                self.height,
                !0,
            )
            .map_err(cap)?
            .reply()
            .map_err(cap)?;
        let expected = usize::from(self.width) * usize::from(self.height) * 4;
        if reply.data.len() != expected {
            return Err(CaptureError(format!(
                "expected {expected} bytes, got {}",
                reply.data.len()
            )));
        }
        Ok(reply.data)
    }
}
