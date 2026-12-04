use crate::policy::{MAX_PASSWORD_LEN, MIN_PASSWORD_LEN};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// 62 alphanumeric characters.
const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// 62 * 4 = 248. Random bytes at or above this value are discarded so that
/// `byte % 62` is uniform. Without this, some characters would be more likely.
const REJECT_AT: u8 = 248;

/// Why password generation failed.
#[derive(Debug)]
pub enum GenerateError {
    /// The requested length is outside `MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN`.
    LengthOutOfRange(usize),
    /// The OS random number generator failed.
    Rng(getrandom::Error),
}

impl fmt::Display for GenerateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GenerateError::LengthOutOfRange(n) => write!(
                f,
                "password length {n} is outside {MIN_PASSWORD_LEN}..={MAX_PASSWORD_LEN}"
            ),
            GenerateError::Rng(e) => write!(f, "system random source failed: {e}"),
        }
    }
}

impl std::error::Error for GenerateError {}

/// Generates a random alphanumeric password of `len` characters.
///
/// Randomness comes from the OS through `getrandom`. The returned value zeroes
/// its memory when dropped.
pub fn generate_password(len: usize) -> Result<Zeroizing<String>, GenerateError> {
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&len) {
        return Err(GenerateError::LengthOutOfRange(len));
    }
    let mut out = Zeroizing::new(String::with_capacity(len));
    let mut buf = [0u8; 64];
    while out.len() < len {
        getrandom::fill(&mut buf).map_err(GenerateError::Rng)?;
        for &b in buf.iter() {
            if out.len() == len {
                break;
            }
            if b < REJECT_AT {
                out.push(char::from(ALPHABET[usize::from(b % 62)]));
            }
        }
    }
    buf.zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn length_and_alphabet() {
        let pw = generate_password(MIN_PASSWORD_LEN).unwrap();
        assert_eq!(pw.len(), MIN_PASSWORD_LEN);
        assert!(pw.bytes().all(|b| ALPHABET.contains(&b)));
    }

    #[test]
    fn rejects_out_of_range_lengths() {
        assert!(matches!(
            generate_password(MIN_PASSWORD_LEN - 1),
            Err(GenerateError::LengthOutOfRange(_))
        ));
        assert!(matches!(
            generate_password(MAX_PASSWORD_LEN + 1),
            Err(GenerateError::LengthOutOfRange(_))
        ));
    }

    #[test]
    fn outputs_are_distinct() {
        let set: HashSet<String> = (0..200)
            .map(|_| generate_password(MIN_PASSWORD_LEN).unwrap().to_string())
            .collect();
        assert_eq!(set.len(), 200);
    }

    #[test]
    fn maximum_length_works() {
        let pw = generate_password(MAX_PASSWORD_LEN).unwrap();
        assert_eq!(pw.len(), MAX_PASSWORD_LEN);
    }
}
