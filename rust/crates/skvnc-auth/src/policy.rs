/// Shortest allowed password, in bytes.
pub const MIN_PASSWORD_LEN: usize = 16;
/// Longest allowed password, in bytes. Caps the cost of hashing one attempt.
pub const MAX_PASSWORD_LEN: usize = 128;

/// Why a password fails the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    TooShort,
    TooLong,
    ContainsControlCharacters,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::TooShort => {
                write!(f, "password must be at least {MIN_PASSWORD_LEN} bytes")
            }
            PolicyError::TooLong => write!(f, "password must be at most {MAX_PASSWORD_LEN} bytes"),
            PolicyError::ContainsControlCharacters => {
                write!(f, "password must not contain control characters")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// Checks a password chosen by the user. Lengths are counted in bytes.
pub fn validate_password(password: &str) -> Result<(), PolicyError> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(PolicyError::TooShort);
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(PolicyError::TooLong);
    }
    if password.chars().any(char::is_control) {
        return Err(PolicyError::ContainsControlCharacters);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_minimum_and_maximum() {
        assert!(validate_password(&"a".repeat(MIN_PASSWORD_LEN)).is_ok());
        assert!(validate_password(&"a".repeat(MAX_PASSWORD_LEN)).is_ok());
    }

    #[test]
    fn rejects_empty_short_and_long() {
        assert_eq!(validate_password(""), Err(PolicyError::TooShort));
        assert_eq!(
            validate_password(&"a".repeat(MIN_PASSWORD_LEN - 1)),
            Err(PolicyError::TooShort)
        );
        assert_eq!(
            validate_password(&"a".repeat(MAX_PASSWORD_LEN + 1)),
            Err(PolicyError::TooLong)
        );
    }

    #[test]
    fn rejects_control_characters() {
        let pw = format!("{}\n{}", "a".repeat(10), "b".repeat(10));
        assert_eq!(
            validate_password(&pw),
            Err(PolicyError::ContainsControlCharacters)
        );
    }
}
