//! Back-office passwords (RFC-0008 §2, ADR-0124 §2): Argon2id with the `argon2` crate's
//! defaults (19 MiB, 2 passes, 1 lane), stored as a PHC string; at least [`MIN_CHARS`].

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};

use super::AuthError;

/// The fewest characters a back-office password may have, counted as Unicode scalar values.
pub const MIN_CHARS: usize = 12;

/// A fixed hash with the same parameters [`hash`] uses, checked when the username does not
/// exist (ruling W10), so a missing user costs the same time as a wrong password. Its password
/// was 24 random bytes, thrown away; nobody knows it.
const DUMMY_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$UvGkkOFJXE9pD0wJ/wa5Gw$\
                         QOtgyB7AxMp0aJnGcj7SoeCK/GJtFFEjz/AsvhYeVrg";

/// The PHC string of `password`: Argon2id v19 with `Argon2::default()` and a random 16-byte salt
/// from the operating system (`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`).
pub fn hash(password: &str) -> Result<String, AuthError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|_| AuthError::Hash)
}

/// Whether `password` matches the stored `phc`, with the parameters the string records. A PHC
/// string that does not parse, or names something Argon2 cannot check, is a mismatch.
pub fn verify(phc: &str, password: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), phc)
        .is_ok()
}

/// Runs one verify against [`DUMMY_PHC`] and ignores the answer (ruling W10).
pub fn verify_dummy(password: &str) {
    std::hint::black_box(verify(DUMMY_PHC, password));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_round_trips() {
        let phc = hash("kata sandi panjang").unwrap();
        assert!(phc.starts_with("$argon2id$"), "{phc}");
        assert!(verify(&phc, "kata sandi panjang"));
        assert!(!verify(&phc, "kata sandi pendek"));
        assert!(!verify("not a phc string", "kata sandi panjang"));
        assert!(!verify("", "kata sandi panjang"));
        // Two hashes of one password differ (a new salt each time).
        assert_ne!(hash("kata sandi panjang").unwrap(), phc);
    }

    #[test]
    fn the_dummy_hash_has_the_parameters_of_a_real_one() {
        let real = hash("x").unwrap();
        let params = |phc: &str| phc.rsplitn(3, '$').nth(2).map(str::to_owned);
        assert_eq!(params(DUMMY_PHC), params(&real));
        // It parses as a PHC hash, so the verify runs Argon2id instead of failing early.
        assert!(argon2::PasswordHash::new(DUMMY_PHC).is_ok());
        assert!(!verify(DUMMY_PHC, ""));
        verify_dummy("anything");
    }
}
