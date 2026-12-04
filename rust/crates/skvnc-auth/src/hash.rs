use crate::policy::MAX_PASSWORD_LEN;
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use std::fmt;

/// Salt length in bytes. 16 bytes is the recommended minimum.
pub const SALT_LEN: usize = 16;

/// Why hashing or verification failed.
#[derive(Debug)]
pub enum HashError {
    /// The OS random number generator failed.
    Rng(getrandom::Error),
    /// Argon2 could not produce a hash.
    Hashing,
    /// The stored value is not a valid PHC hash string.
    InvalidStoredHash,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashError::Rng(e) => write!(f, "system random source failed: {e}"),
            HashError::Hashing => write!(f, "password hashing failed"),
            HashError::InvalidStoredHash => write!(f, "stored password hash is invalid"),
        }
    }
}

impl std::error::Error for HashError {}

/// Hashes a password with Argon2id using the crate defaults (RFC 9106 and
/// OWASP-aligned: m = 19 MiB, t = 2, p = 1) and a fresh random salt.
///
/// Returns a PHC string such as `$argon2id$v=19$m=19456,t=2,p=1$...`. It holds
/// the parameters, salt, and hash, so verification needs nothing else.
pub fn hash_password(password: &str) -> Result<String, HashError> {
    let mut salt_bytes = [0u8; SALT_LEN];
    getrandom::fill(&mut salt_bytes).map_err(HashError::Rng)?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| HashError::Hashing)?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), salt.as_salt())
        .map_err(|_| HashError::Hashing)?;
    Ok(hash.to_string())
}

/// Checks `password` against a stored PHC hash.
///
/// Returns `Ok(false)` for an empty or oversized password without hashing it,
/// so an attacker cannot force expensive work with huge inputs. The comparison
/// inside Argon2 is constant-time.
pub fn verify_password(password: &str, stored: &str) -> Result<bool, HashError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Ok(false);
    }
    let parsed = PasswordHash::new(stored).map_err(|_| HashError::InvalidStoredHash)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct-horse-battery-staple-9";

    #[test]
    fn round_trip_accepts_correct_password() {
        let stored = hash_password(PW).unwrap();
        assert!(stored.starts_with("$argon2id$"));
        assert!(verify_password(PW, &stored).unwrap());
    }

    #[test]
    fn rejects_wrong_password() {
        let stored = hash_password(PW).unwrap();
        assert!(!verify_password("wrong-password-value", &stored).unwrap());
    }

    #[test]
    fn stored_value_does_not_contain_password() {
        let stored = hash_password(PW).unwrap();
        assert!(!stored.contains(PW));
    }

    #[test]
    fn same_password_gets_different_salts() {
        let a = hash_password(PW).unwrap();
        let b = hash_password(PW).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn empty_and_oversized_are_rejected_without_hashing() {
        let stored = hash_password(PW).unwrap();
        assert!(!verify_password("", &stored).unwrap());
        let huge = "a".repeat(MAX_PASSWORD_LEN + 1);
        assert!(!verify_password(&huge, &stored).unwrap());
    }

    #[test]
    fn invalid_stored_hash_is_an_error() {
        assert!(matches!(
            verify_password(PW, "not-a-phc-string"),
            Err(HashError::InvalidStoredHash)
        ));
    }
}
