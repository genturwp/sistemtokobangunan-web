//! Back-office sessions (`admin_session`, migration 0003; RFC-0008 §2, ADR-0124 §5 and §6): a
//! 32-byte random token in cookie `stb_admin`, stored only as its SHA-256, valid for
//! [`SESSION_HOURS`], with a per-session CSRF token that every admin `POST` carries.
//!
//! Neither token is ever logged; the `Debug` of [`NewSession`] and [`Session`] hides them.

use std::fmt;

use axum::http::{HeaderMap, header};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use super::stored_time;

/// How long a session lasts after sign-in.
pub const SESSION_HOURS: i64 = 8;

/// The session cookie's name.
pub const COOKIE_NAME: &str = "stb_admin";

/// Random bytes in a session token and in a CSRF token.
const TOKEN_BYTES: usize = 32;

/// `bytes` random bytes from the operating system, as lowercase hex.
pub fn random_hex(bytes: usize) -> Result<String, getrandom::Error> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer)?;
    Ok(hex(&buffer))
}

/// The SHA-256 of `text` as lowercase hex: how tokens are stored.
pub fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether `a` and `b` are equal, in time that depends only on their lengths (the lengths of
/// tokens are not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// A session just made: the token for the cookie and the CSRF token for its forms.
#[derive(Clone, PartialEq, Eq)]
pub struct NewSession {
    pub token: String,
    pub csrf: String,
}

impl fmt::Debug for NewSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSession")
            .field("token", &"<hidden>")
            .field("csrf", &"<hidden>")
            .finish()
    }
}

/// A signed-in session found by its cookie.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    pub id: i64,
    pub user_id: i64,
    pub username: String,
    /// The CSRF token every form of this session posts back.
    pub csrf: String,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("csrf", &"<hidden>")
            .finish()
    }
}

/// Makes a session for `user_id` at `now`, valid for [`SESSION_HOURS`], and deletes every
/// expired session first. Only the token's SHA-256 is stored.
pub fn create(
    conn: &Connection,
    user_id: i64,
    now: OffsetDateTime,
) -> rusqlite::Result<NewSession> {
    let random = |bytes| {
        random_hex(bytes).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    };
    let session = NewSession {
        token: random(TOKEN_BYTES)?,
        csrf: random(TOKEN_BYTES)?,
    };
    let created_at = stored_time(now)?;
    let expires_at = stored_time(now + Duration::hours(SESSION_HOURS))?;
    // Stored times share one shape, so they compare as text.
    conn.execute(
        "DELETE FROM admin_session WHERE expires_at <= ?1",
        [&created_at],
    )?;
    conn.execute(
        "INSERT INTO admin_session (token_sha256, user_id, csrf, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            sha256_hex(&session.token),
            user_id,
            session.csrf,
            created_at,
            expires_at
        ],
    )?;
    Ok(session)
}

/// The session whose cookie carries `token`, if it has not expired at `now` and its account is
/// not disabled. A session expires at its `expires_at`, to the second.
pub fn find(
    conn: &Connection,
    token: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<Option<Session>> {
    conn.query_row(
        "SELECT s.id, s.user_id, u.username, s.csrf
         FROM admin_session s JOIN admin_user u ON u.id = s.user_id
         WHERE s.token_sha256 = ?1 AND s.expires_at > ?2 AND u.disabled_at IS NULL",
        params![sha256_hex(token), stored_time(now)?],
        |row| {
            Ok(Session {
                id: row.get(0)?,
                user_id: row.get(1)?,
                username: row.get(2)?,
                csrf: row.get(3)?,
            })
        },
    )
    .optional()
}

/// Ends the session (sign-out).
pub fn end(conn: &Connection, session_id: i64) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM admin_session WHERE id = ?1", [session_id])?;
    Ok(())
}

/// The `stb_admin` cookie's value when it is a token (64 lowercase hex characters), else
/// `None`. Read by hand (RFC-0008 §2): the first `stb_admin` in the `Cookie` headers counts.
pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let value = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == COOKIE_NAME).then_some(value)
        })?;
    let is_token = value.len() == 2 * TOKEN_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    is_token.then(|| value.to_owned())
}

/// The `Set-Cookie` value that gives the browser `token` for the session's lifetime.
pub fn set_cookie(token: &str) -> String {
    format!(
        "{COOKIE_NAME}={token}; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age={}",
        SESSION_HOURS * 3600
    )
}

/// The `Set-Cookie` value that makes the browser forget the session cookie (sign-out).
pub fn clear_cookie() -> String {
    format!("{COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::account;
    use crate::db::Db;
    use axum::http::HeaderValue;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-09 03:00:00 UTC);

    fn owner(conn: &Connection) -> i64 {
        account::create(conn, "owner", "p", &[1], 1, NOW).unwrap()
    }

    fn rows(conn: &Connection) -> Vec<(String, String, String, String)> {
        let mut stmt = conn
            .prepare(
                "SELECT token_sha256, csrf, created_at, expires_at FROM admin_session ORDER BY id",
            )
            .unwrap();
        stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    #[test]
    fn random_hex_is_lowercase_hex_of_the_length() {
        let a = random_hex(32).unwrap();
        assert_eq!(a.len(), 64);
        assert!(
            a.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(a, random_hex(32).unwrap());
        assert_eq!(random_hex(16).unwrap().len(), 32);
    }

    #[test]
    fn sha256_hex_matches_the_known_digest() {
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn ct_eq_compares_whole_slices() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(ct_eq(b"", b""));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"", b"a"));
    }

    #[test]
    fn create_stores_the_hash_and_find_returns_the_session_until_it_expires() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let user = owner(&conn);
        let new = create(&conn, user, NOW).unwrap();
        assert_ne!(new.token, new.csrf);
        assert_eq!(
            rows(&conn),
            [(
                sha256_hex(&new.token),
                new.csrf.clone(),
                "2026-12-09T03:00:00Z".to_owned(),
                "2026-12-09T11:00:00Z".to_owned()
            )]
        );

        let found = find(
            &conn,
            &new.token,
            NOW + Duration::hours(8) - Duration::seconds(1),
        )
        .unwrap()
        .unwrap();
        assert_eq!(found.user_id, user);
        assert_eq!(found.username, "owner");
        assert_eq!(found.csrf, new.csrf);
        assert!(
            find(&conn, &new.token, NOW + Duration::hours(8))
                .unwrap()
                .is_none()
        );
        assert!(
            find(&conn, &new.csrf, NOW).unwrap().is_none(),
            "the CSRF token is no cookie"
        );

        let shown = format!("{new:?} {found:?}");
        assert!(
            !shown.contains(&new.token) && !shown.contains(&new.csrf),
            "{shown}"
        );
    }

    #[test]
    fn create_deletes_expired_sessions_and_end_deletes_one() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let user = owner(&conn);
        let old = create(&conn, user, NOW).unwrap();
        let later = create(&conn, user, NOW + Duration::hours(1)).unwrap();
        assert_eq!(rows(&conn).len(), 2);
        // At 8 hours the first has expired; making a new one deletes it.
        let newest = create(&conn, user, NOW + Duration::hours(8)).unwrap();
        let hashes: Vec<String> = rows(&conn).into_iter().map(|row| row.0).collect();
        assert_eq!(
            hashes,
            [sha256_hex(&later.token), sha256_hex(&newest.token)]
        );
        assert!(find(&conn, &old.token, NOW).unwrap().is_none());

        let session = find(&conn, &later.token, NOW + Duration::hours(8))
            .unwrap()
            .unwrap();
        end(&conn, session.id).unwrap();
        assert!(
            find(&conn, &later.token, NOW + Duration::hours(8))
                .unwrap()
                .is_none()
        );
        assert_eq!(rows(&conn).len(), 1);
    }

    #[test]
    fn a_disabled_account_has_no_session() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let user = owner(&conn);
        let new = create(&conn, user, NOW).unwrap();
        conn.execute(
            "UPDATE admin_user SET disabled_at = '2026-12-09T04:00:00Z'",
            [],
        )
        .unwrap();
        assert!(find(&conn, &new.token, NOW).unwrap().is_none());
    }

    #[test]
    fn cookie_token_reads_only_a_well_formed_stb_admin() {
        let token = "0123456789abcdef".repeat(4);
        let headers = |values: &[&str]| {
            let mut map = HeaderMap::new();
            for value in values {
                map.append(header::COOKIE, HeaderValue::from_str(value).unwrap());
            }
            map
        };
        assert_eq!(cookie_token(&headers(&[])), None);
        assert_eq!(
            cookie_token(&headers(&[&format!("stb_admin={token}")])),
            Some(token.clone())
        );
        assert_eq!(
            cookie_token(&headers(&[&format!("a=1; stb_admin={token}; b=2")])),
            Some(token.clone())
        );
        assert_eq!(
            cookie_token(&headers(&["a=1", &format!("stb_admin={token}")])),
            Some(token.clone())
        );
        for bad in [
            "stb_admin=".to_owned(),
            format!("stb_admin={}", token.to_uppercase()),
            format!("stb_admin={}", &token[..63]),
            format!("stb_admin={token}0"),
            format!("stb_admin=\"{}\"", &token[..62]),
            format!("xstb_admin={token}"),
            format!("stb_admin_x={token}"),
        ] {
            assert_eq!(cookie_token(&headers(&[&bad])), None, "{bad}");
        }
    }

    #[test]
    fn cookies_have_the_global_attributes() {
        assert_eq!(
            set_cookie("ab"),
            "stb_admin=ab; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=28800"
        );
        assert_eq!(
            clear_cookie(),
            "stb_admin=; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=0"
        );
    }
}
