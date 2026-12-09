//! TOTP (RFC 6238) for the back office's second factor (RFC-0008 §2, ADR-0124 §3): HMAC-SHA-1,
//! 6 digits, 30-second steps, one step of drift either side, and no step used twice.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

/// The length of one step in seconds (RFC 6238 §4.1, the default every app uses).
pub const STEP_SECS: i64 = 30;

/// Codes are 6 digits: the truncated value modulo 10⁶.
const MODULUS: u32 = 1_000_000;

/// The step a Unix time falls in (`T0 = 0`); a time before 1970 counts down, not toward zero.
pub fn step_of(unix_secs: i64) -> i64 {
    unix_secs.div_euclid(STEP_SECS)
}

/// The 6-digit code of `step` (HOTP, RFC 4226 §5.3: HMAC-SHA-1 of the step as 8 big-endian
/// bytes, then dynamic truncation), as a number below 10⁶; shown with leading zeros.
pub fn code_at(secret: &[u8], step: i64) -> u32 {
    let mut mac =
        <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("HMAC accepts a key of any length");
    // Steps are not negative for any time after 1970; the counter is the step's 8 bytes.
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = usize::from(hash[hash.len() - 1] & 0x0f);
    let truncated = u32::from_be_bytes([
        hash[offset],
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]) & 0x7fff_ffff;
    truncated % MODULUS
}

/// The step `code` belongs to, among the step of `unix_secs` and one either side, or `None`.
///
/// `code` must be exactly 6 ASCII digits once surrounding white space is trimmed and ASCII
/// spaces are removed (authenticator apps show `123 456`). A step at or below `last_step` (the
/// last one used to sign in) never matches, so a seen code cannot be used again, nor an older
/// one.
pub fn verify(secret: &[u8], code: &str, unix_secs: i64, last_step: Option<i64>) -> Option<i64> {
    let code: String = code.trim().chars().filter(|c| *c != ' ').collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let given: u32 = code.parse().ok()?;
    let now = step_of(unix_secs);
    (now - 1..=now + 1)
        .filter(|step| last_step.is_none_or(|last| *step > last))
        .find(|&step| code_at(secret, step) == given)
}

/// A new 20-byte (160-bit) secret from the operating system's random source (RFC 4226 §4
/// recommends 160 bits).
pub fn new_secret() -> Result<[u8; 20], getrandom::Error> {
    let mut secret = [0u8; 20];
    getrandom::fill(&mut secret)?;
    Ok(secret)
}

/// The `otpauth://` line an authenticator app reads (Key Uri Format), for `username` (already
/// checked by [`super::account::valid_username`], so nothing needs escaping) and the secret in
/// Base32.
pub fn otpauth_uri(username: &str, secret_b32: &str) -> String {
    format!(
        "otpauth://totp/SistemTokoBangunan:{username}?secret={secret_b32}\
         &issuer=SistemTokoBangunan&algorithm=SHA1&digits=6&period=30"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The RFC 6238 appendix B SHA-1 seed.
    const SEED: &[u8] = b"12345678901234567890";

    fn code_text(secret: &[u8], step: i64) -> String {
        format!("{:06}", code_at(secret, step))
    }

    #[test]
    fn totp_matches_rfc6238_sha1_vectors() {
        // RFC 6238 appendix B, the 8-digit values mod 10⁶.
        for (unix_secs, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code_text(SEED, step_of(unix_secs)), code, "at {unix_secs}");
        }
    }

    #[test]
    fn totp_accepts_one_step_of_drift_and_refuses_replay() {
        let now = 1_111_111_111;
        assert_eq!(step_of(now), 37_037_037);
        assert_eq!(
            verify(SEED, &code_text(SEED, 37_037_036), now, None),
            Some(37_037_036)
        );
        assert_eq!(
            verify(SEED, &code_text(SEED, 37_037_038), now, None),
            Some(37_037_038)
        );
        assert_eq!(verify(SEED, &code_text(SEED, 37_037_034), now, None), None);
        let current = code_text(SEED, 37_037_037);
        assert_eq!(verify(SEED, &current, now, None), Some(37_037_037));
        assert_eq!(verify(SEED, &current, now, Some(37_037_037)), None);
        assert_eq!(
            verify(SEED, &current, now, Some(37_037_036)),
            Some(37_037_037)
        );
        // The step before the last used one is refused too.
        assert_eq!(
            verify(SEED, &code_text(SEED, 37_037_036), now, Some(37_037_037)),
            None
        );
        for bad in ["12345", "1234567", "", "12 345", "１２３４５６", "-12345"] {
            assert_eq!(verify(SEED, bad, now, None), None, "{bad:?}");
        }
        assert_eq!(
            verify(SEED, &format!(" {current}\n"), now, None),
            Some(37_037_037)
        );
        // As an authenticator app shows it: `123 456`.
        assert_eq!(
            verify(
                SEED,
                &format!("{} {}", &current[..3], &current[3..]),
                now,
                None
            ),
            Some(37_037_037)
        );
        // Spaces are dropped, nothing else: still six digits are needed.
        assert_eq!(verify(SEED, "12 345 ", now, None), None);
        assert_eq!(
            verify(
                SEED,
                &format!("{}\t{}", &current[..3], &current[3..]),
                now,
                None
            ),
            None
        );
    }

    #[test]
    fn step_of_counts_whole_steps() {
        assert_eq!(step_of(0), 0);
        assert_eq!(step_of(29), 0);
        assert_eq!(step_of(30), 1);
        assert_eq!(step_of(-1), -1);
    }

    #[test]
    fn new_secrets_differ() {
        assert_ne!(new_secret().unwrap(), new_secret().unwrap());
    }

    #[test]
    fn otpauth_uri_names_the_issuer_and_parameters() {
        assert_eq!(
            otpauth_uri("owner", "MZXW6YTBOI"),
            "otpauth://totp/SistemTokoBangunan:owner?secret=MZXW6YTBOI\
             &issuer=SistemTokoBangunan&algorithm=SHA1&digits=6&period=30"
        );
    }
}
