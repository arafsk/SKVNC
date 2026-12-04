//! Host password generation, Argon2id verification, and online-guessing lockout.
//!
//! See `docs/adr/0002-authentication-and-password.md`. This crate does no I/O
//! beyond the OS random number generator. Time is passed in by the caller.

#![forbid(unsafe_code)]

mod generate;
mod hash;
mod lockout;
mod policy;

pub use generate::{generate_password, GenerateError};
pub use hash::{hash_password, verify_password, HashError};
pub use lockout::{Lockout, LockoutConfig, LockoutError};
pub use policy::{validate_password, PolicyError, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN};
