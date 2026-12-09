//! The back office's sign-in pieces (RFC-0008 §2; ADR-0123, ADR-0124): Base32 and TOTP for the
//! second factor, Argon2id passwords, the admin accounts, their sessions and the append-only
//! admin log.
//!
//! Nothing here logs: passwords, TOTP secrets and codes never reach a log line or an error.

pub mod account;
pub mod base32;
pub mod log;
pub mod password;
pub mod session;
pub mod totp;

use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// Why a sign-in piece failed. Carries no secret and no library error that could.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// Argon2id could not hash (the system random source or memory failed).
    #[error("the password could not be hashed")]
    Hash,
}

/// `at` as the back-office tables store it: RFC 3339 in UTC, to the second
/// (`2026-12-09T03:04:05Z`), like migrations 0001–0002.
pub fn stored_time(at: OffsetDateTime) -> rusqlite::Result<String> {
    at.to_offset(UtcOffset::UTC)
        .truncate_to_second()
        .format(&Rfc3339)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn stored_time_is_utc_to_the_second() {
        assert_eq!(
            stored_time(datetime!(2026-12-09 10:04:05.678 +07:00)).unwrap(),
            "2026-12-09T03:04:05Z"
        );
    }
}
