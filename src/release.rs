//! Releases of the installer and their one-time download tokens (`release`, `download_token`,
//! migration 0003; RFC-0008 §3, ADR-0125).
//!
//! A release is *Draf*, *Pilot* or *Publik*; at most one is *Pilot* and one *Publik* (partial
//! unique indexes). Moving a release into a state that another holds sends that other one back
//! to *Draf* in the same transaction, and every way out of *Pilot* clears the pilot code's
//! SHA-256 in the same statement (the table's CHECK). The installer itself is a file
//! [`file_path`] in `STB_RELEASES_DIR`; this module only names it.
//!
//! Pilot codes and download tokens are stored only as their SHA-256 and never logged.

use std::path::{Path, PathBuf};

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ValueRef};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use time::{Duration, OffsetDateTime};

use crate::auth::session::{random_hex, sha256_hex};
use crate::auth::stored_time;

/// The largest installer accepted: 25 MiB (NFR-04; ADR-0125 §4).
pub const MAX_BYTES: u64 = 25 * 1024 * 1024;

/// The longest version, in characters.
pub const MAX_VERSION_CHARS: usize = 32;

/// The longest release notes, in characters.
pub const MAX_NOTES_CHARS: usize = 2000;

/// How long a download token can be used after it is issued (ADR-0125 §6).
pub const TOKEN_HOURS: i64 = 24;

/// Random bytes in a download token.
const TOKEN_BYTES: usize = 32;

/// Random bytes in a pilot code (128 bits; ADR-0125 §2).
pub const PILOT_CODE_BYTES: usize = 16;

/// Where a release stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Uploaded, not offered to anyone.
    Draf,
    /// Offered through the private pilot address.
    Pilot,
    /// Offered on the public site.
    Publik,
}

impl State {
    /// The value stored in `release.state`.
    pub fn code(self) -> &'static str {
        match self {
            State::Draf => "draf",
            State::Pilot => "pilot",
            State::Publik => "publik",
        }
    }

    /// The name shown in *Rilis*.
    pub fn label(self) -> &'static str {
        match self {
            State::Draf => "Draf",
            State::Pilot => "Pilot",
            State::Publik => "Publik",
        }
    }

    fn from_code(code: &str) -> Option<State> {
        match code {
            "draf" => Some(State::Draf),
            "pilot" => Some(State::Pilot),
            "publik" => Some(State::Publik),
            _ => None,
        }
    }
}

impl FromSql for State {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<State> {
        State::from_code(value.as_str()?).ok_or(FromSqlError::InvalidType)
    }
}

/// One release as stored. Times are stored times (RFC 3339 UTC to the second).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub id: i64,
    pub version: String,
    pub notes: String,
    pub size_bytes: i64,
    /// SHA-256 of the installer, lowercase hex.
    pub sha256: String,
    pub state: State,
    pub uploaded_at: String,
    pub state_changed_at: String,
    pub downloads: i64,
}

/// The columns [`from_row`] reads, from a `release` aliased `r`.
const COLUMNS: &str = "r.id, r.version, r.notes, r.size_bytes, r.sha256, r.state, r.uploaded_at, \
                       r.state_changed_at, r.downloads";

/// A [`Release`] from [`COLUMNS`] starting at column `at`.
fn from_row(row: &Row<'_>, at: usize) -> rusqlite::Result<Release> {
    Ok(Release {
        id: row.get(at)?,
        version: row.get(at + 1)?,
        notes: row.get(at + 2)?,
        size_bytes: row.get(at + 3)?,
        sha256: row.get(at + 4)?,
        state: row.get(at + 5)?,
        uploaded_at: row.get(at + 6)?,
        state_changed_at: row.get(at + 7)?,
        downloads: row.get(at + 8)?,
    })
}

/// Whether `version` is `N.N.N` with an optional `-` and a suffix of ASCII letters, digits and
/// dots, at most [`MAX_VERSION_CHARS`] characters (`1.0.0`, `1.0.0-beta.1`).
pub fn valid_version(version: &str) -> bool {
    if version.len() > MAX_VERSION_CHARS {
        return false;
    }
    let (core, suffix) = match version.split_once('-') {
        Some((core, suffix)) => (core, Some(suffix)),
        None => (version, None),
    };
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && suffix.is_none_or(|s| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        })
}

/// The installer file of release `id` in `dir`: `release-<id>.exe`. No uploaded file name ever
/// reaches the disk (RFC-0008 §3).
pub fn file_path(dir: &Path, id: i64) -> PathBuf {
    dir.join(format!("release-{id}.exe"))
}

/// A new pilot code: [`PILOT_CODE_BYTES`] random bytes as lowercase hex.
pub fn new_pilot_code() -> Result<String, getrandom::Error> {
    random_hex(PILOT_CODE_BYTES)
}

/// Stores a release uploaded at `now` as *Draf* and returns its id. A version already used
/// fails with SQLite's constraint violation.
pub fn insert(
    conn: &Connection,
    version: &str,
    notes: &str,
    size: u64,
    sha256: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<i64> {
    let at = stored_time(now)?;
    let size = i64::try_from(size)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    conn.execute(
        "INSERT INTO release (version, notes, size_bytes, sha256, state, uploaded_at,
                              state_changed_at)
         VALUES (?1, ?2, ?3, ?4, 'draf', ?5, ?5)",
        params![version, notes, size, sha256, at],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Whether a release with `version` exists.
pub fn version_exists(conn: &Connection, version: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM release WHERE version = ?1)",
        [version],
        |row| row.get(0),
    )
}

/// Every release, newest upload first.
pub fn list(conn: &Connection) -> rusqlite::Result<Vec<Release>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM release r ORDER BY r.uploaded_at DESC, r.id DESC"
    ))?;
    stmt.query_map([], |row| from_row(row, 0))?.collect()
}

/// The release with `id`.
pub fn get(conn: &Connection, id: i64) -> rusqlite::Result<Option<Release>> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM release r WHERE r.id = ?1"),
        [id],
        |row| from_row(row, 0),
    )
    .optional()
}

/// The release in `state`, for *Pilot* and *Publik* (at most one each).
fn holder(conn: &Connection, state: State) -> rusqlite::Result<Option<Release>> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM release r WHERE r.state = ?1"),
        [state.code()],
        |row| from_row(row, 0),
    )
    .optional()
}

/// The *Publik* release, if any.
pub fn publik(conn: &Connection) -> rusqlite::Result<Option<Release>> {
    holder(conn, State::Publik)
}

/// The *Pilot* release whose pilot code has SHA-256 `code_sha256`, if any.
pub fn pilot_by_code(conn: &Connection, code_sha256: &str) -> rusqlite::Result<Option<Release>> {
    conn.query_row(
        &format!(
            "SELECT {COLUMNS} FROM release r
             WHERE r.state = 'pilot' AND r.pilot_code_sha256 = ?1"
        ),
        [code_sha256],
        |row| from_row(row, 0),
    )
    .optional()
}

/// What a state change did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// No release has that id; nothing changed.
    Missing,
    /// The release is already in that state; nothing changed.
    Already(Release),
    /// The release moved; `before` is how it was, `replaced` the release that held the new
    /// state and went back to *Draf*.
    Done {
        before: Release,
        replaced: Option<Release>,
    },
}

/// Sets release `id` to `state` at `at`, with `pilot_sha` (which must be `Some` exactly for
/// *Pilot*).
fn set_state(
    tx: &Transaction<'_>,
    id: i64,
    state: State,
    pilot_sha: Option<&str>,
    at: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE release SET state = ?2, pilot_code_sha256 = ?3, state_changed_at = ?4
         WHERE id = ?1",
        params![id, state.code(), pilot_sha, at],
    )?;
    Ok(())
}

/// Moves release `id` into `state` (*Pilot* or *Publik*); the other holder of `state` goes back
/// to *Draf* first, with no pilot code.
fn take_state(
    tx: &Transaction<'_>,
    id: i64,
    state: State,
    pilot_sha: Option<&str>,
    now: OffsetDateTime,
) -> rusqlite::Result<Step> {
    let Some(before) = get(tx, id)? else {
        return Ok(Step::Missing);
    };
    let at = stored_time(now)?;
    let replaced = holder(tx, state)?.filter(|other| other.id != id);
    if let Some(other) = &replaced {
        set_state(tx, other.id, State::Draf, None, &at)?;
    }
    set_state(tx, id, state, pilot_sha, &at)?;
    Ok(Step::Done { before, replaced })
}

/// Makes release `id` the *Pilot* with the pilot code whose SHA-256 is `code_sha256`. On the
/// current *Pilot* itself it only replaces the code ('Alamat baru'): the old address stops. A
/// *Publik* release is left as it is ([`Step::Already`]): it would leave the home page. Runs
/// inside the caller's transaction, which also writes the admin log.
pub fn make_pilot(
    tx: &Transaction<'_>,
    id: i64,
    code_sha256: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<Step> {
    match get(tx, id)? {
        Some(release) if release.state == State::Publik => Ok(Step::Already(release)),
        _ => take_state(tx, id, State::Pilot, Some(code_sha256), now),
    }
}

/// Makes release `id` the *Publik* release; a *Pilot* loses its code in the same statement.
pub fn make_publik(tx: &Transaction<'_>, id: i64, now: OffsetDateTime) -> rusqlite::Result<Step> {
    match get(tx, id)? {
        Some(release) if release.state == State::Publik => Ok(Step::Already(release)),
        _ => take_state(tx, id, State::Publik, None, now),
    }
}

/// 'Tarik': takes release `id` back to *Draf*; its pilot code, if any, stops working and its
/// unused download tokens are no longer usable ([`usable_token`]).
pub fn withdraw(tx: &Transaction<'_>, id: i64, now: OffsetDateTime) -> rusqlite::Result<Step> {
    let Some(before) = get(tx, id)? else {
        return Ok(Step::Missing);
    };
    if before.state == State::Draf {
        return Ok(Step::Already(before));
    }
    set_state(tx, id, State::Draf, None, &stored_time(now)?)?;
    Ok(Step::Done {
        before,
        replaced: None,
    })
}

/// Deletes release `id` if it is a *Draf* (its download tokens go with it); `false` when it is
/// missing or not a *Draf*. The caller removes the file after the commit.
pub fn delete_draf(tx: &Transaction<'_>, id: i64) -> rusqlite::Result<bool> {
    let deleted = tx.execute("DELETE FROM release WHERE id = ?1 AND state = 'draf'", [id])?;
    Ok(deleted == 1)
}

/// Whether `token` has the shape of a download token: 64 lowercase hex characters.
pub fn is_token(token: &str) -> bool {
    token.len() == 2 * TOKEN_BYTES
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Issues a download token for `lead_id` and `release_id` at `now` and returns it as hex; only
/// its SHA-256 is stored.
pub fn issue_token(
    conn: &Connection,
    lead_id: i64,
    release_id: i64,
    now: OffsetDateTime,
) -> rusqlite::Result<String> {
    let token = random_hex(TOKEN_BYTES)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    conn.execute(
        "INSERT INTO download_token (token_sha256, lead_id, release_id, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![sha256_hex(&token), lead_id, release_id, stored_time(now)?],
    )?;
    Ok(token)
}

/// The token's id, release and lead when `token` can download at `now`: unused, issued less
/// than [`TOKEN_HOURS`] ago, and its release is *Pilot* or *Publik*.
pub fn usable_token(
    conn: &Connection,
    token: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<Option<(i64, Release, i64)>> {
    if !is_token(token) {
        return Ok(None);
    }
    // Stored times share one shape, so they compare as text.
    let oldest = stored_time(now - Duration::hours(TOKEN_HOURS))?;
    conn.query_row(
        &format!(
            "SELECT t.id, t.lead_id, {COLUMNS}
             FROM download_token t JOIN release r ON r.id = t.release_id
             WHERE t.token_sha256 = ?1 AND t.used_at IS NULL AND t.created_at > ?2
               AND r.state IN ('pilot', 'publik')"
        ),
        params![sha256_hex(token), oldest],
        |row| Ok((row.get(0)?, from_row(row, 2)?, row.get(1)?)),
    )
    .optional()
}

/// Spends token `token_id` at `now` in one transaction (ruling W6): marks it used, counts the
/// download on `release_id` and sets the lead's `last_download_at`. `false`, with nothing
/// changed, when the token was used meanwhile or its release left *Pilot* and *Publik*.
pub fn redeem(
    conn: &mut Connection,
    token_id: i64,
    release_id: i64,
    lead_id: i64,
    now: OffsetDateTime,
) -> rusqlite::Result<bool> {
    let at = stored_time(now)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let spent = tx.execute(
        "UPDATE download_token SET used_at = ?2
         WHERE id = ?1 AND used_at IS NULL
           AND release_id IN (SELECT id FROM release WHERE state IN ('pilot', 'publik'))",
        params![token_id, at],
    )?;
    if spent != 1 {
        return Ok(false);
    }
    tx.execute(
        "UPDATE release SET downloads = downloads + 1 WHERE id = ?1",
        [release_id],
    )?;
    tx.execute(
        "UPDATE lead SET last_download_at = ?2 WHERE id = ?1",
        params![lead_id, at],
    )?;
    tx.commit()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-09 03:00:00 UTC);

    #[test]
    fn versions() {
        for good in [
            "0.0.0",
            "1.0.0",
            "1.0.0-beta.1",
            "10.20.30-RC1",
            "1.2.3-a.b.c",
        ] {
            assert!(valid_version(good), "{good}");
        }
        for bad in [
            "",
            "1",
            "1.0",
            "1.0.0.0",
            "1..0",
            "a.b.c",
            "1.0.0-",
            "1.0.0-beta 1",
            "1.0.0-beta_1",
            "1.0.0-beta-1",
            " 1.0.0",
            "v1.0.0",
            "1.0.0-ä",
        ] {
            assert!(!valid_version(bad), "{bad}");
        }
        let longest = format!("1.0.0-{}", "a".repeat(26));
        assert_eq!(longest.len(), MAX_VERSION_CHARS);
        assert!(valid_version(&longest));
        assert!(!valid_version(&format!("{longest}a")));
    }

    #[test]
    fn file_path_is_fixed() {
        assert_eq!(
            file_path(Path::new("/srv/r"), 7),
            PathBuf::from("/srv/r/release-7.exe")
        );
    }

    #[test]
    fn insert_list_and_states() {
        let db = Db::open_in_memory().unwrap();
        let mut conn = db.lock_blocking();
        let a = insert(&conn, "1.0.0", "a", 10, "aa", NOW).unwrap();
        let b = insert(&conn, "1.0.1", "", 20, "bb", NOW + Duration::minutes(1)).unwrap();
        let error = insert(&conn, "1.0.0", "", 1, "cc", NOW).unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
        assert!(version_exists(&conn, "1.0.1").unwrap());
        assert!(!version_exists(&conn, "1.0.2").unwrap());

        let all = list(&conn).unwrap();
        assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), [b, a]);
        assert_eq!(all[1].state, State::Draf);
        assert_eq!(all[1].uploaded_at, "2026-12-09T03:00:00Z");

        let tx = conn.transaction().unwrap();
        assert_eq!(make_pilot(&tx, 99, "x", NOW).unwrap(), Step::Missing);
        assert!(matches!(
            make_pilot(&tx, a, "code-a", NOW).unwrap(),
            Step::Done { replaced: None, .. }
        ));
        let step = make_pilot(&tx, b, "code-b", NOW).unwrap();
        let Step::Done { replaced, .. } = step else {
            panic!("{step:?}")
        };
        assert_eq!(replaced.map(|r| r.id), Some(a));
        assert!(pilot_by_code(&tx, "code-a").unwrap().is_none());
        assert_eq!(pilot_by_code(&tx, "code-b").unwrap().unwrap().id, b);
        assert_eq!(get(&tx, a).unwrap().unwrap().state, State::Draf);

        assert!(matches!(
            make_publik(&tx, b, NOW).unwrap(),
            Step::Done { replaced: None, .. }
        ));
        assert!(pilot_by_code(&tx, "code-b").unwrap().is_none());
        assert!(matches!(
            make_publik(&tx, b, NOW).unwrap(),
            Step::Already(_)
        ));
        assert_eq!(publik(&tx).unwrap().unwrap().id, b);
        // A *Publik* release cannot be made *Pilot*: nothing changes.
        assert!(matches!(
            make_pilot(&tx, b, "code-c", NOW).unwrap(),
            Step::Already(_)
        ));
        assert_eq!(get(&tx, b).unwrap().unwrap().state, State::Publik);
        assert!(pilot_by_code(&tx, "code-c").unwrap().is_none());
        assert!(!delete_draf(&tx, b).unwrap());
        assert!(matches!(withdraw(&tx, b, NOW).unwrap(), Step::Done { .. }));
        assert!(matches!(withdraw(&tx, b, NOW).unwrap(), Step::Already(_)));
        assert!(publik(&tx).unwrap().is_none());
        assert!(delete_draf(&tx, b).unwrap());
        assert!(get(&tx, b).unwrap().is_none());
        tx.commit().unwrap();
    }

    #[test]
    fn a_token_is_spent_once() {
        let db = Db::open_in_memory().unwrap();
        let mut conn = db.lock_blocking();
        conn.execute(
            "INSERT INTO lead (kind, name, whatsapp, store_name, consent_at, created_at)
             VALUES ('trial', 'B', '+6281234567890', 'T', ?1, ?1)",
            ["2026-12-09T02:00:00Z"],
        )
        .unwrap();
        let lead = conn.last_insert_rowid();
        let id = insert(&conn, "1.0.0", "", 10, "aa", NOW).unwrap();
        let token = issue_token(&conn, lead, id, NOW).unwrap();
        assert!(is_token(&token));
        assert!(
            usable_token(&conn, &token, NOW).unwrap().is_none(),
            "a Draf"
        );
        {
            let tx = conn.transaction().unwrap();
            make_publik(&tx, id, NOW).unwrap();
            tx.commit().unwrap();
        }
        let (token_id, release, found_lead) = usable_token(&conn, &token, NOW).unwrap().unwrap();
        assert_eq!((release.id, found_lead), (id, lead));
        assert!(redeem(&mut conn, token_id, id, lead, NOW).unwrap());
        assert!(!redeem(&mut conn, token_id, id, lead, NOW).unwrap());
        assert!(usable_token(&conn, &token, NOW).unwrap().is_none());
        assert_eq!(get(&conn, id).unwrap().unwrap().downloads, 1);
        assert!(
            usable_token(&conn, &token.to_uppercase(), NOW)
                .unwrap()
                .is_none()
        );
    }
}
