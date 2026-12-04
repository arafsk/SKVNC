//! SKVNC host library. The CLI is in `main.rs`.
//!
//! Alpha scope: Linux X11, view-only, one session at a time, Raw encoding.
//! See `docs/adr/` for the design this implements.

#![forbid(unsafe_code)]

pub mod capture;
pub mod credentials;
pub mod home;
pub mod identity;
pub mod session;

/// Default listen address. Loopback only, so nothing is exposed by default (AGENTS.md).
pub const DEFAULT_BIND: &str = "127.0.0.1:5900";
