//! The host password. It is generated on first run, shown once, and stored only as an
//! Argon2id hash (ADR 0002). `reset` replaces it and invalidates the old one.

use crate::home::{ensure_private_dir, write_private};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

const HASH_FILE: &str = "password.phc";
/// Length of generated passwords. Above the 16-character policy minimum.
pub const PASSWORD_LEN: usize = 20;

/// Creates the password if none exists. Returns the new password once, or `None`.
pub fn ensure(
    dir: &Path,
) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error + Send + Sync>> {
    ensure_private_dir(dir)?;
    if dir.join(HASH_FILE).exists() {
        return Ok(None);
    }
    Ok(Some(create(dir)?))
}

/// Replaces the password. The old password stops working for new connections.
pub fn reset(dir: &Path) -> Result<Zeroizing<String>, Box<dyn std::error::Error + Send + Sync>> {
    ensure_private_dir(dir)?;
    create(dir)
}

/// Loads the stored PHC hash.
pub fn load_hash(dir: &Path) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    Ok(fs::read_to_string(dir.join(HASH_FILE))?.trim().to_string())
}

fn create(dir: &Path) -> Result<Zeroizing<String>, Box<dyn std::error::Error + Send + Sync>> {
    let password = skvnc_auth::generate_password(PASSWORD_LEN)?;
    let hash = skvnc_auth::hash_password(&password)?;
    write_private(&dir.join(HASH_FILE), hash.as_bytes())?;
    Ok(password)
}
