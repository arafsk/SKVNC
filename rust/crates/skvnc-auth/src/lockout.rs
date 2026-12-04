/// Lockout settings. Times are in whole seconds on a monotonic clock that the caller provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutConfig {
    /// Consecutive failures before the first lockout.
    pub max_failures: u32,
    /// Lockout length at the first lockout, in seconds.
    pub base_delay_secs: u64,
    /// Upper bound on any lockout, in seconds.
    pub max_delay_secs: u64,
}

impl Default for LockoutConfig {
    /// Proposed defaults, pending the threat-model review in ADR 0002:
    /// 5 failures, then 1 s doubling up to 15 minutes.
    fn default() -> Self {
        LockoutConfig {
            max_failures: 5,
            base_delay_secs: 1,
            max_delay_secs: 15 * 60,
        }
    }
}

/// Returned while the host is locked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutError {
    pub retry_after_secs: u64,
}

impl std::fmt::Display for LockoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "too many failed attempts; retry in {} s",
            self.retry_after_secs
        )
    }
}

impl std::error::Error for LockoutError {}

/// Tracks failed password attempts and enforces exponential backoff.
///
/// Call `check` before verifying a password. Call `record_failure` or
/// `record_success` after the attempt.
#[derive(Debug, Clone, Copy)]
pub struct Lockout {
    config: LockoutConfig,
    failures: u32,
    locked_until: u64,
}

impl Lockout {
    pub fn new(config: LockoutConfig) -> Self {
        Lockout {
            config,
            failures: 0,
            locked_until: 0,
        }
    }

    /// Returns an error while the lockout is active. Otherwise the attempt may proceed.
    pub fn check(&self, now: u64) -> Result<(), LockoutError> {
        if now < self.locked_until {
            Err(LockoutError {
                retry_after_secs: self.locked_until - now,
            })
        } else {
            Ok(())
        }
    }

    /// Records a failed attempt and starts a lockout once the threshold is reached.
    pub fn record_failure(&mut self, now: u64) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= self.config.max_failures {
            // First lockout uses base delay; each later failure doubles it.
            let exponent = (self.failures - self.config.max_failures).min(32);
            let delay = self
                .config
                .base_delay_secs
                .saturating_mul(1u64 << exponent)
                .min(self.config.max_delay_secs);
            self.locked_until = now.saturating_add(delay);
        }
    }

    /// Records a successful attempt and clears all state.
    pub fn record_success(&mut self) {
        self.failures = 0;
        self.locked_until = 0;
    }

    /// Consecutive failures since the last success.
    pub fn failures(&self) -> u32 {
        self.failures
    }
}

impl Default for Lockout {
    fn default() -> Self {
        Lockout::new(LockoutConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> LockoutConfig {
        LockoutConfig {
            max_failures: 3,
            base_delay_secs: 2,
            max_delay_secs: 10,
        }
    }

    #[test]
    fn no_lockout_below_threshold() {
        let mut l = Lockout::new(cfg());
        l.record_failure(0);
        l.record_failure(0);
        assert!(l.check(0).is_ok());
    }

    #[test]
    fn locks_at_threshold_then_unlocks() {
        let mut l = Lockout::new(cfg());
        for _ in 0..3 {
            l.record_failure(100);
        }
        assert_eq!(
            l.check(100),
            Err(LockoutError {
                retry_after_secs: 2
            })
        );
        assert_eq!(
            l.check(101),
            Err(LockoutError {
                retry_after_secs: 1
            })
        );
        assert!(l.check(102).is_ok());
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        let mut l = Lockout::new(cfg());
        for _ in 0..3 {
            l.record_failure(0);
        }
        // Failure 4 -> 4 s, failure 5 -> 8 s, failure 6 -> capped at 10 s.
        l.record_failure(2);
        assert_eq!(
            l.check(2),
            Err(LockoutError {
                retry_after_secs: 4
            })
        );
        l.record_failure(6);
        assert_eq!(
            l.check(6),
            Err(LockoutError {
                retry_after_secs: 8
            })
        );
        l.record_failure(14);
        assert_eq!(
            l.check(14),
            Err(LockoutError {
                retry_after_secs: 10
            })
        );
    }

    #[test]
    fn success_resets_everything() {
        let mut l = Lockout::new(cfg());
        for _ in 0..3 {
            l.record_failure(0);
        }
        l.record_success();
        assert_eq!(l.failures(), 0);
        assert!(l.check(0).is_ok());
    }

    #[test]
    fn huge_failure_counts_do_not_overflow() {
        let mut l = Lockout::new(LockoutConfig {
            max_failures: 1,
            base_delay_secs: u64::MAX,
            max_delay_secs: u64::MAX,
        });
        for i in 0..100 {
            l.record_failure(u64::MAX - i);
        }
        assert!(l.check(0).is_err());
    }

    #[test]
    fn default_config_matches_adr_proposal() {
        let d = LockoutConfig::default();
        assert_eq!(
            (d.max_failures, d.base_delay_secs, d.max_delay_secs),
            (5, 1, 900)
        );
    }
}
