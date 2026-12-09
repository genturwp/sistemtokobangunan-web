//! Back-office accounts (`admin_user`, migration 0003; RFC-0008 §2 and §7, ADR-0124): made
//! from the command line, one `owner` at 1.0.
//!
//! The functions take a `&Connection`, so callers run them inside their own transaction
//! together with the admin-log row.

use std::fmt;

use rusqlite::{Connection, OptionalExtension, params};
use time::OffsetDateTime;

use super::stored_time;

/// The fewest and most characters of a username.
const USERNAME_CHARS: std::ops::RangeInclusive<usize> = 3..=32;

/// One `admin_user` row. Its `Debug` hides the password hash and the TOTP secret.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminUser {
    pub id: i64,
    pub username: String,
    /// The Argon2id PHC string.
    pub password_phc: String,
    /// The raw TOTP secret (20 bytes when made by [`super::totp::new_secret`]).
    pub totp_secret: Vec<u8>,
    /// The last TOTP step used to sign in or to confirm the secret.
    pub last_totp_step: Option<i64>,
    /// Whether `disabled_at` is set.
    pub disabled: bool,
}

impl fmt::Debug for AdminUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminUser")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_phc", &"<hidden>")
            .field("totp_secret", &"<hidden>")
            .field("last_totp_step", &self.last_totp_step)
            .field("disabled", &self.disabled)
            .finish()
    }
}

/// Whether `username` is 3 to 32 characters of `a`–`z`, `0`–`9`, `.`, `_` and `-`.
pub fn valid_username(username: &str) -> bool {
    USERNAME_CHARS.contains(&username.len())
        && username.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Inserts an `owner` account with `last_totp_step = totp_step` (the step of the code that
/// confirmed the secret) and `created_at = now`; returns its id. A taken username fails with
/// SQLite's unique-constraint error.
pub fn create(
    conn: &Connection,
    username: &str,
    phc: &str,
    secret: &[u8],
    totp_step: i64,
    now: OffsetDateTime,
) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO admin_user (username, password_phc, totp_secret, last_totp_step, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![username, phc, secret, totp_step, stored_time(now)?],
    )?;
    Ok(conn.last_insert_rowid())
}

/// The account named `username`, if any.
pub fn by_name(conn: &Connection, username: &str) -> rusqlite::Result<Option<AdminUser>> {
    conn.query_row(
        "SELECT id, username, password_phc, totp_secret, last_totp_step, disabled_at IS NOT NULL
         FROM admin_user WHERE username = ?1",
        [username],
        |row| {
            Ok(AdminUser {
                id: row.get(0)?,
                username: row.get(1)?,
                password_phc: row.get(2)?,
                totp_secret: row.get(3)?,
                last_totp_step: row.get(4)?,
                disabled: row.get(5)?,
            })
        },
    )
    .optional()
}

/// Deletes every session of the account.
fn end_sessions(conn: &Connection, user_id: i64) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM admin_session WHERE user_id = ?1", [user_id])?;
    Ok(())
}

/// `QueryReturnedNoRows` unless exactly one row changed.
fn one_row(changed: usize) -> rusqlite::Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(rusqlite::Error::QueryReturnedNoRows)
    }
}

/// Replaces the account's password hash and deletes every session of the account (ADR-0124
/// §5: a reset ends them). `QueryReturnedNoRows` when no account has `user_id`.
pub fn set_password(conn: &Connection, user_id: i64, phc: &str) -> rusqlite::Result<()> {
    one_row(conn.execute(
        "UPDATE admin_user SET password_phc = ?2 WHERE id = ?1",
        params![user_id, phc],
    )?)?;
    end_sessions(conn, user_id)
}

/// Replaces the account's TOTP secret, sets `last_totp_step` to the step of the code that
/// confirmed it, and deletes every session of the account. `QueryReturnedNoRows` when no
/// account has `user_id`.
pub fn set_totp(
    conn: &Connection,
    user_id: i64,
    secret: &[u8],
    totp_step: i64,
) -> rusqlite::Result<()> {
    one_row(conn.execute(
        "UPDATE admin_user SET totp_secret = ?2, last_totp_step = ?3 WHERE id = ?1",
        params![user_id, secret, totp_step],
    )?)?;
    end_sessions(conn, user_id)
}

/// Records `step` as the account's last used TOTP step, only if it is later than the stored
/// one. Returns whether it was recorded: `false` means another sign-in used this step (or a
/// later one) first, so the code must be refused as a replay.
pub fn set_last_step(conn: &Connection, user_id: i64, step: i64) -> rusqlite::Result<bool> {
    let changed = conn.execute(
        "UPDATE admin_user SET last_totp_step = ?2
         WHERE id = ?1 AND (last_totp_step IS NULL OR last_totp_step < ?2)",
        params![user_id, step],
    )?;
    Ok(changed == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-09 03:04:05 UTC);

    fn session(conn: &Connection, user_id: i64, token: &str) {
        conn.execute(
            "INSERT INTO admin_session (token_sha256, user_id, csrf, created_at, expires_at)
             VALUES (?1, ?2, 'c', '2026-12-09T03:04:05Z', '2026-12-09T11:04:05Z')",
            params![token, user_id],
        )
        .unwrap();
    }

    fn sessions(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM admin_session", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn usernames_are_3_to_32_of_the_allowed_characters() {
        for good in ["abc", "owner", "pemilik.toko_1-a", &"a".repeat(32)] {
            assert!(valid_username(good), "{good:?}");
        }
        for bad in [
            "",
            "ab",
            &"a".repeat(33),
            "Owner",
            "own er",
            "pémilik",
            "a/b",
            "abc\n",
        ] {
            assert!(!valid_username(bad), "{bad:?}");
        }
    }

    #[test]
    fn create_and_by_name_round_trip() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let id = create(&conn, "owner", "$argon2id$x", &[1, 2, 3], 42, NOW).unwrap();
        let user = by_name(&conn, "owner").unwrap().unwrap();
        assert_eq!(
            user,
            AdminUser {
                id,
                username: "owner".into(),
                password_phc: "$argon2id$x".into(),
                totp_secret: vec![1, 2, 3],
                last_totp_step: Some(42),
                disabled: false,
            }
        );
        let (role, created_at): (String, String) = conn
            .query_row(
                "SELECT role, created_at FROM admin_user WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (role.as_str(), created_at.as_str()),
            ("owner", "2026-12-09T03:04:05Z")
        );
        assert!(by_name(&conn, "other").unwrap().is_none());
        assert!(create(&conn, "owner", "p", &[1], 1, NOW).is_err());
        let shown = format!("{user:?}");
        assert!(!shown.contains("argon2"), "{shown}");
    }

    #[test]
    fn set_password_and_set_totp_end_only_that_users_sessions() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let id = create(&conn, "owner", "old", &[1], 10, NOW).unwrap();
        let other = create(&conn, "other", "p", &[2], 10, NOW).unwrap();
        session(&conn, id, "a");
        session(&conn, other, "b");
        set_password(&conn, id, "new").unwrap();
        assert_eq!(sessions(&conn), 1);
        assert_eq!(
            by_name(&conn, "owner").unwrap().unwrap().password_phc,
            "new"
        );

        session(&conn, id, "c");
        set_totp(&conn, id, &[9, 9], 77).unwrap();
        assert_eq!(sessions(&conn), 1);
        let user = by_name(&conn, "owner").unwrap().unwrap();
        assert_eq!(
            (user.totp_secret, user.last_totp_step),
            (vec![9, 9], Some(77))
        );

        assert!(matches!(
            set_password(&conn, 999, "x"),
            Err(rusqlite::Error::QueryReturnedNoRows)
        ));
        assert!(matches!(
            set_totp(&conn, 999, &[1], 1),
            Err(rusqlite::Error::QueryReturnedNoRows)
        ));
    }

    #[test]
    fn set_last_step_only_moves_forward() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let id = create(&conn, "owner", "p", &[1], 10, NOW).unwrap();
        assert!(set_last_step(&conn, id, 11).unwrap());
        assert!(!set_last_step(&conn, id, 11).unwrap());
        assert!(!set_last_step(&conn, id, 5).unwrap());
        assert_eq!(
            by_name(&conn, "owner").unwrap().unwrap().last_totp_step,
            Some(11)
        );
    }

    #[test]
    fn a_disabled_account_reads_as_disabled() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let id = create(&conn, "owner", "p", &[1], 10, NOW).unwrap();
        conn.execute(
            "UPDATE admin_user SET disabled_at = '2026-12-10T00:00:00Z' WHERE id = ?1",
            [id],
        )
        .unwrap();
        assert!(by_name(&conn, "owner").unwrap().unwrap().disabled);
    }
}
