//! Reading and writing `licence_key` and `activation` (migration 0002, ADR-0105 §1).
//!
//! Every function takes a `&Connection`, so the API and the server commands can run several in
//! one transaction (a `rusqlite::Transaction` derefs to one). An activation request is
//! [`activate`] inside one `Immediate` transaction the caller opens (after refusing an unknown
//! or blocked key) and commits; the licence is signed after the commit.
//!
//! Timestamps are stored as RFC 3339 in UTC, truncated to the second (`2026-12-02T03:04:05Z`),
//! so they compare correctly as text; dates as `YYYY-MM-DD`.

use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use stb_licence::{LicenceEdition, LicenceKey};
use time::format_description::BorrowedFormatItem;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, OffsetDateTime, UtcOffset};

use super::rules::{self, Decision};
use super::{ActivationRow, How, KeyRow, NewKey};

/// How a date is stored.
const DAY: &[BorrowedFormatItem<'static>] = format_description!("[year]-[month]-[day]");

/// The columns of `licence_key`, in [`key_row`]'s order.
const KEY_COLUMNS: &str = "id, key, buyer_name, whatsapp, store_name, edition, update_until, \
                           created_at, changed_at, blocked_at, note";

/// The columns of `activation`, in [`activation_row`]'s order.
const ACTIVATION_COLUMNS: &str =
    "act, key_id, part_a, part_b, activated_at, revoked_at, signed_at, how, counted";

/// What [`activate`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Activated {
    /// The rule that applied.
    pub decision: Decision,
    /// The activation to sign a licence for; `None` when the request was refused.
    pub act: Option<i64>,
}

/// Runs one activation request of the key for the PC with parts `fp` (ADR-0105 §2–§3): reads the
/// key's state, [`rules::decide`]s, and for a move [`revoke`]s the old activation **before**
/// [`record_activation`] records the new one (the table allows one active activation per key).
/// The first activation is recorded not counted, a move counted. Then [`mark_signed`] at `now`,
/// the time the caller writes as the licence's `issued`. A refused request
/// ([`Decision::LimitReached`], [`Decision::UnreadablePc`]) writes nothing.
///
/// `tx` must be an `Immediate` transaction, so two requests for one key cannot both read the
/// same state. On an error the caller drops it uncommitted, which undoes a revoke already made.
/// A signing that fails after the commit is retried by the same PC, which is then
/// [`Decision::SamePc`] and counts nothing more.
pub fn activate(
    tx: &Transaction<'_>,
    key_id: i64,
    fp: &[String; 2],
    how: How,
    force: bool,
    now: OffsetDateTime,
) -> rusqlite::Result<Activated> {
    let active = active_activation(tx, key_id)?;
    let had_any = has_activations(tx, key_id)?;
    let moves = counted_moves_since(tx, key_id, now - rules::MOVE_WINDOW)?;
    let decision = rules::decide(active.as_ref(), had_any, moves, fp, force);
    let act = match decision {
        Decision::SamePc { act } => act,
        Decision::First => record_activation(tx, key_id, fp, how, false, now)?,
        Decision::Move { revoke: old } => {
            if let Some(old) = old {
                revoke(tx, old, now)?;
            }
            record_activation(tx, key_id, fp, how, true, now)?
        }
        Decision::LimitReached | Decision::UnreadablePc => {
            return Ok(Activated {
                decision,
                act: None,
            });
        }
    };
    mark_signed(tx, act, fp, now)?;
    Ok(Activated {
        decision,
        act: Some(act),
    })
}

/// Stores a new key and returns its id. A key already stored is refused (UNIQUE).
pub fn create_key(conn: &Connection, new: &NewKey, now: OffsetDateTime) -> rusqlite::Result<i64> {
    conn.query_row(
        "INSERT INTO licence_key (key, buyer_name, whatsapp, store_name, edition, update_until, \
         created_at, note) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) RETURNING id",
        params![
            new.key.as_str(),
            new.buyer_name,
            new.whatsapp,
            new.store_name,
            new.edition.code(),
            stored_day(new.update_until)?,
            stored_time(now)?,
            new.note,
        ],
        |row| row.get(0),
    )
}

/// The key `key`, if it is stored.
pub fn find_key(conn: &Connection, key: &LicenceKey) -> rusqlite::Result<Option<KeyRow>> {
    conn.query_row(
        &format!("SELECT {KEY_COLUMNS} FROM licence_key WHERE key = ?1"),
        [key.as_str()],
        key_row,
    )
    .optional()
}

/// The key's active (not revoked) activation, if it has one.
pub fn active_activation(
    conn: &Connection,
    key_id: i64,
) -> rusqlite::Result<Option<ActivationRow>> {
    conn.query_row(
        &format!(
            "SELECT {ACTIVATION_COLUMNS} FROM activation \
             WHERE key_id = ?1 AND revoked_at IS NULL"
        ),
        [key_id],
        activation_row,
    )
    .optional()
}

/// The activation `act`, revoked or not, if it exists. The caller checks it is the key's.
pub fn find_activation(conn: &Connection, act: i64) -> rusqlite::Result<Option<ActivationRow>> {
    conn.query_row(
        &format!("SELECT {ACTIVATION_COLUMNS} FROM activation WHERE act = ?1"),
        [act],
        activation_row,
    )
    .optional()
}

/// Every activation of the key, oldest first (`licence-show`).
pub fn activations_of(conn: &Connection, key_id: i64) -> rusqlite::Result<Vec<ActivationRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {ACTIVATION_COLUMNS} FROM activation WHERE key_id = ?1 ORDER BY act"
    ))?;
    stmt.query_map([key_id], activation_row)?.collect()
}

/// Whether the key was ever activated.
pub fn has_activations(conn: &Connection, key_id: i64) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM activation WHERE key_id = ?1)",
        [key_id],
        |row| row.get(0),
    )
}

/// The key's counted moves activated at `since` or later (the caller passes
/// `now - rules::MOVE_WINDOW`). `since` is truncated to the second like the stored times.
pub fn counted_moves_since(
    conn: &Connection,
    key_id: i64,
    since: OffsetDateTime,
) -> rusqlite::Result<u32> {
    conn.query_row(
        "SELECT count(*) FROM activation \
         WHERE key_id = ?1 AND counted = 1 AND activated_at >= ?2",
        params![key_id, stored_time(since)?],
        |row| row.get(0),
    )
}

/// Records an activation of the key on the PC with parts `fp` (`""` for an unread part; not
/// both) and returns its `act`. Refused while the key has another active activation: revoke it
/// first.
pub fn record_activation(
    conn: &Connection,
    key_id: i64,
    fp: &[String; 2],
    how: How,
    counted: bool,
    now: OffsetDateTime,
) -> rusqlite::Result<i64> {
    let [part_a, part_b] = fp;
    conn.query_row(
        "INSERT INTO activation (key_id, part_a, part_b, activated_at, how, counted) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING act",
        params![
            key_id,
            part_a,
            part_b,
            stored_time(now)?,
            how.code(),
            counted
        ],
        |row| row.get(0),
    )
}

/// Revokes the active activation `act` (its key moved to another PC). An unknown or already
/// revoked `act` is [`rusqlite::Error::QueryReturnedNoRows`], so the transaction is rolled back
/// rather than recording a second active activation.
pub fn revoke(conn: &Connection, act: i64, now: OffsetDateTime) -> rusqlite::Result<()> {
    let changed = conn.execute(
        "UPDATE activation SET revoked_at = ?2 WHERE act = ?1 AND revoked_at IS NULL",
        params![act, stored_time(now)?],
    )?;
    one_row(changed)
}

/// Records that a licence for the active activation `act` is signed at `now` for the parts
/// `fp`: a PC that changed one part keeps its `act` and from now on is known by its current
/// parts (ADR-0102 §2). A part sent as `""` keeps the stored one, so a value the PC failed to
/// read once never wipes a known part. An unknown or revoked `act` is
/// [`rusqlite::Error::QueryReturnedNoRows`].
pub fn mark_signed(
    conn: &Connection,
    act: i64,
    fp: &[String; 2],
    now: OffsetDateTime,
) -> rusqlite::Result<()> {
    let [part_a, part_b] = fp;
    let changed = conn.execute(
        "UPDATE activation SET part_a = coalesce(nullif(?2, ''), part_a), \
         part_b = coalesce(nullif(?3, ''), part_b), signed_at = ?4 \
         WHERE act = ?1 AND revoked_at IS NULL",
        params![act, part_a, part_b, stored_time(now)?],
    )?;
    one_row(changed)
}

/// Changes the key's edition and/or update-until (an upgrade or a renewal) and sets
/// `changed_at`, so the store's next status check brings a newly signed licence (ADR-0104). A
/// `None` keeps the stored value; both `None` is refused with [`NothingToChange`] (as a
/// [`rusqlite::Error::ToSqlConversionFailure`]) and changes nothing. An unknown key is
/// [`rusqlite::Error::QueryReturnedNoRows`].
pub fn change_key(
    conn: &Connection,
    key_id: i64,
    edition: Option<LicenceEdition>,
    update_until: Option<Date>,
    now: OffsetDateTime,
) -> rusqlite::Result<()> {
    if edition.is_none() && update_until.is_none() {
        return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
            NothingToChange,
        )));
    }
    let update_until = update_until.map(stored_day).transpose()?;
    let changed = conn.execute(
        "UPDATE licence_key SET edition = coalesce(?2, edition), \
         update_until = coalesce(?3, update_until), changed_at = ?4 WHERE id = ?1",
        params![
            key_id,
            edition.map(LicenceEdition::code),
            update_until,
            stored_time(now)?
        ],
    )?;
    one_row(changed)
}

/// Blocks the key (a refund): from then on it is refused and its PC gets a blocked notice. A key
/// already blocked keeps its first time. An unknown key is
/// [`rusqlite::Error::QueryReturnedNoRows`].
pub fn block_key(conn: &Connection, key_id: i64, now: OffsetDateTime) -> rusqlite::Result<()> {
    let changed = conn.execute(
        "UPDATE licence_key SET blocked_at = coalesce(blocked_at, ?2) WHERE id = ?1",
        params![key_id, stored_time(now)?],
    )?;
    one_row(changed)
}

/// Unblocks the key (ADR-0108): clears `blocked_at` and sets `changed_at` to `now`, so the
/// blocked PC's next status check brings a newly signed licence, which lifts the blocked notice
/// in the app (ADR-0104). A key that is unknown or not blocked is
/// [`rusqlite::Error::QueryReturnedNoRows`] and nothing changes: `changed_at` is never set
/// for a key that was not blocked.
pub fn unblock_key(conn: &Connection, key_id: i64, now: OffsetDateTime) -> rusqlite::Result<()> {
    let changed = conn.execute(
        "UPDATE licence_key SET blocked_at = NULL, changed_at = ?2 \
         WHERE id = ?1 AND blocked_at IS NOT NULL",
        params![key_id, stored_time(now)?],
    )?;
    one_row(changed)
}

/// `Ok` when exactly one row changed; otherwise the row was not there.
fn one_row(changed: usize) -> rusqlite::Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(rusqlite::Error::QueryReturnedNoRows)
    }
}

fn key_row(row: &Row<'_>) -> rusqlite::Result<KeyRow> {
    let key: String = row.get(1)?;
    let edition: String = row.get(5)?;
    Ok(KeyRow {
        id: row.get(0)?,
        key: LicenceKey::parse(&key).map_err(|error| bad_column(1, error))?,
        buyer_name: row.get(2)?,
        whatsapp: row.get(3)?,
        store_name: row.get(4)?,
        edition: edition_of(&edition).ok_or_else(|| bad_column(5, BadValue(edition)))?,
        update_until: read_day(row, 6)?,
        created_at: read_time(row, 7)?,
        changed_at: read_optional_time(row, 8)?,
        blocked_at: read_optional_time(row, 9)?,
        note: row.get(10)?,
    })
}

fn activation_row(row: &Row<'_>) -> rusqlite::Result<ActivationRow> {
    let how: String = row.get(7)?;
    Ok(ActivationRow {
        act: row.get(0)?,
        key_id: row.get(1)?,
        fp: [row.get(2)?, row.get(3)?],
        activated_at: read_time(row, 4)?,
        revoked_at: read_optional_time(row, 5)?,
        signed_at: read_optional_time(row, 6)?,
        how: How::from_code(&how).ok_or_else(|| bad_column(7, BadValue(how)))?,
        counted: row.get(8)?,
    })
}

/// The edition of a stored code (`lite`, `standard`, `pro`); `None` for any other text.
pub fn edition_of(code: &str) -> Option<LicenceEdition> {
    [
        LicenceEdition::Lite,
        LicenceEdition::Standard,
        LicenceEdition::Pro,
    ]
    .into_iter()
    .find(|edition| edition.code() == code)
}

/// `at` as stored: RFC 3339 in UTC, to the second.
fn stored_time(at: OffsetDateTime) -> rusqlite::Result<String> {
    at.to_offset(UtcOffset::UTC)
        .truncate_to_second()
        .format(&Rfc3339)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

/// `date` as stored: `YYYY-MM-DD`.
fn stored_day(date: Date) -> rusqlite::Result<String> {
    date.format(DAY)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

fn read_time(row: &Row<'_>, column: usize) -> rusqlite::Result<OffsetDateTime> {
    let text: String = row.get(column)?;
    OffsetDateTime::parse(&text, &Rfc3339).map_err(|error| bad_column(column, error))
}

fn read_optional_time(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<OffsetDateTime>> {
    let text: Option<String> = row.get(column)?;
    text.map(|text| OffsetDateTime::parse(&text, &Rfc3339).map_err(|e| bad_column(column, e)))
        .transpose()
}

fn read_day(row: &Row<'_>, column: usize) -> rusqlite::Result<Date> {
    let text: String = row.get(column)?;
    Date::parse(&text, DAY).map_err(|error| bad_column(column, error))
}

/// A stored value this code cannot read.
fn bad_column(
    column: usize,
    error: impl std::error::Error + Send + Sync + 'static,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(column, Type::Text, Box::new(error))
}

/// [`change_key`] was given neither an edition nor an update-until.
#[derive(Debug, thiserror::Error)]
#[error("nothing to change: give an edition or an update-until")]
pub struct NothingToChange;

/// A stored text outside the values a CHECK allows.
#[derive(Debug, thiserror::Error)]
#[error("unexpected stored value {0:?}")]
struct BadValue(String);
