//! *Prospek* (RFC-0008 §5; ADR-0126 §3–§5; rulings W9, W11): the lead list with its filters and
//! order, the estimated trial day, the follow-up message of each stage and its `wa.me` link,
//! editing and deleting a lead, and the 12-month cleanup `lead-expire`.
//!
//! Nothing here logs. Callers write `admin_log` rows with a lead's id and status only, never
//! its name, number, email or notes (ruling W9).

use rusqlite::{Connection, OptionalExtension, params};
use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime, UtcOffset};

use crate::auth::stored_time;
use crate::lead::LEAD_RETENTION_MONTHS;

/// Days of the app's free trial (`sisa_hari` counts down from it).
pub const TRIAL_DAYS: i64 = 14;

/// Longest message template, in characters (global constraints).
pub const MAX_TEMPLATE_CHARS: usize = 1000;

/// Longest note on a lead, in characters.
pub const MAX_NOTES_CHARS: usize = 2000;

/// Longest search text kept, in characters.
pub const MAX_QUERY_CHARS: usize = 100;

/// A template with a placeholder other than the three (global constraints).
pub const UNKNOWN_PLACEHOLDER: &str = "Hanya {nama}, {toko} dan {sisa_hari} yang bisa dipakai.";
/// An empty template.
pub const EMPTY_TEMPLATE: &str = "Teks pesan wajib diisi.";
/// A template over [`MAX_TEMPLATE_CHARS`].
pub const LONG_TEMPLATE: &str = "Teks pesan paling banyak 1.000 karakter.";

/// The statuses of a lead, as `lead.status` stores them (migration 0001).
pub const STATUSES: [&str; 5] = ["baru", "dihubungi", "demo", "beli", "tidak tertarik"];

/// The statuses the default filter 'Aktif' shows (ruling W11).
pub const ACTIVE_STATUSES: [&str; 3] = ["baru", "dihubungi", "demo"];

/// The message stages, in the order of the trial (`message_template.stage`, migration 0003).
pub const STAGES: [&str; 7] = [
    "hari_1", "hari_3", "hari_7", "hari_12", "hari_14", "setelah", "waitlist",
];

/// The kind of a lead: a *Coba Gratis* sign-up or a waitlist sign-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Trial,
    Waitlist,
}

impl Kind {
    /// The value of `lead.kind`, also the filter's value in the address.
    pub fn code(self) -> &'static str {
        match self {
            Kind::Trial => "trial",
            Kind::Waitlist => "waitlist",
        }
    }

    /// The kind for a stored or posted code.
    pub fn from_code(code: &str) -> Option<Kind> {
        match code {
            "trial" => Some(Kind::Trial),
            "waitlist" => Some(Kind::Waitlist),
            _ => None,
        }
    }
}

/// The label of a status in the admin pages.
pub fn status_label(status: &str) -> &'static str {
    match status {
        "baru" => "Baru",
        "dihubungi" => "Dihubungi",
        "demo" => "Demo",
        "beli" => "Beli",
        "tidak tertarik" => "Tidak tertarik",
        _ => "?",
    }
}

/// The stored status for a posted one, if it is one of [`STATUSES`].
pub fn known_status(status: &str) -> Option<&'static str> {
    STATUSES.into_iter().find(|known| *known == status)
}

/// The label of a message stage.
pub fn stage_label(stage: &str) -> &'static str {
    match stage {
        "hari_1" => "Hari 1",
        "hari_3" => "Hari 3",
        "hari_7" => "Hari 7",
        "hari_12" => "Hari 12",
        "hari_14" => "Hari 14",
        "setelah" => "Setelah trial",
        "waitlist" => "Waitlist",
        _ => "?",
    }
}

/// The stored stage for a posted one, if it is one of [`STAGES`].
pub fn known_stage(stage: &str) -> Option<&'static str> {
    STAGES.into_iter().find(|known| *known == stage)
}

/// The trial day of a lead whose last download was at `last_download_at` (a stored time):
/// day 1 is the download's Jakarta date (UTC+7), counted in Jakarta calendar days to `now`'s
/// (ruling W11). `None` when the time does not parse. Never below 1.
pub fn trial_day(last_download_at: &str, now: OffsetDateTime) -> Option<i64> {
    let wib = jakarta()?;
    let downloaded = OffsetDateTime::parse(last_download_at, &Rfc3339).ok()?;
    let from = downloaded.to_offset(wib).date();
    let to = now.to_offset(wib).date();
    Some(((to - from).whole_days() + 1).max(1))
}

/// Jakarta's offset (WIB, UTC+7, no daylight saving).
fn jakarta() -> Option<UtcOffset> {
    UtcOffset::from_hms(7, 0, 0).ok()
}

/// Days left of the trial on `day`: `clamp(15 − day, 0, 14)` (ruling W11).
pub fn days_left(day: i64) -> i64 {
    (TRIAL_DAYS + 1 - day).clamp(0, TRIAL_DAYS)
}

/// The message stage of a lead of `kind` on trial day `day` (`None`: no download yet): the
/// latest of day 1, 3, 7, 12 and 14 at or before the day, `setelah` from day 15, `hari_1`
/// before any download, and `waitlist` for a waitlist lead (ruling W11).
pub fn stage(kind: Kind, day: Option<i64>) -> &'static str {
    match (kind, day) {
        (Kind::Waitlist, _) => "waitlist",
        (Kind::Trial, None) => "hari_1",
        (Kind::Trial, Some(day)) => match day {
            ..=2 => "hari_1",
            3..=6 => "hari_3",
            7..=11 => "hari_7",
            12..=13 => "hari_12",
            14 => "hari_14",
            _ => "setelah",
        },
    }
}

/// `template` with `{nama}`, `{toko}` and `{sisa_hari}` filled in, in one pass (a name that
/// contains `{toko}` stays as typed). `{sisa_hari}` is `-` when there is no download.
pub fn fill(template: &str, nama: &str, toko: &str, sisa_hari: Option<i64>) -> String {
    let sisa_hari = sisa_hari.map_or_else(|| "-".to_owned(), |days| days.to_string());
    let mut filled = String::with_capacity(template.len() + nama.len() + toko.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        filled.push_str(&rest[..open]);
        rest = &rest[open..];
        match placeholder_at(rest) {
            Some((value, len)) => {
                filled.push_str(match value {
                    Placeholder::Nama => nama,
                    Placeholder::Toko => toko,
                    Placeholder::SisaHari => &sisa_hari,
                });
                rest = &rest[len..];
            }
            None => {
                filled.push('{');
                rest = &rest[1..];
            }
        }
    }
    filled.push_str(rest);
    filled
}

/// The placeholders a template may use.
#[derive(Debug, Clone, Copy)]
enum Placeholder {
    Nama,
    Toko,
    SisaHari,
}

/// The placeholder `text` starts with, and its length in bytes.
fn placeholder_at(text: &str) -> Option<(Placeholder, usize)> {
    [
        ("{nama}", Placeholder::Nama),
        ("{toko}", Placeholder::Toko),
        ("{sisa_hari}", Placeholder::SisaHari),
    ]
    .into_iter()
    .find(|(token, _)| text.starts_with(token))
    .map(|(token, placeholder)| (placeholder, token.len()))
}

/// Whether `template` may be saved: not empty, at most [`MAX_TEMPLATE_CHARS`] characters, and
/// every `{` or `}` part of `{nama}`, `{toko}` or `{sisa_hari}`. The error is the message shown.
pub fn check_template(template: &str) -> Result<(), &'static str> {
    if template.trim().is_empty() {
        return Err(EMPTY_TEMPLATE);
    }
    if template.chars().count() > MAX_TEMPLATE_CHARS {
        return Err(LONG_TEMPLATE);
    }
    let mut rest = template;
    while let Some(at) = rest.find(['{', '}']) {
        rest = &rest[at..];
        match placeholder_at(rest) {
            Some((_, len)) => rest = &rest[len..],
            None => return Err(UNKNOWN_PLACEHOLDER),
        }
    }
    Ok(())
}

/// The `wa.me` link that opens a chat with `whatsapp_plus62` (`+628…`) with `text` typed in:
/// `https://wa.me/628…?text=<percent-encoded UTF-8>`. Only `A-Za-z0-9-._~` stay as they are.
pub fn wa_link(whatsapp_plus62: &str, text: &str) -> String {
    let number = whatsapp_plus62.trim_start_matches('+');
    let mut link = format!("https://wa.me/{number}?text=");
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            link.push(char::from(byte));
        } else {
            link.push_str(&format!("%{byte:02X}"));
        }
    }
    link
}

/// Which statuses the list shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusFilter {
    /// `baru`, `dihubungi` and `demo` (the default, ruling W11).
    Aktif,
    /// Every status.
    Semua,
    /// One status, one of [`STATUSES`].
    Only(&'static str),
}

impl StatusFilter {
    /// The filter's value in the address.
    pub fn code(self) -> &'static str {
        match self {
            StatusFilter::Aktif => "aktif",
            StatusFilter::Semua => "semua",
            StatusFilter::Only(status) => status,
        }
    }

    /// The filter for an address value; anything unknown is the default.
    pub fn from_code(code: &str) -> StatusFilter {
        match code {
            "semua" => StatusFilter::Semua,
            other => known_status(other).map_or(StatusFilter::Aktif, StatusFilter::Only),
        }
    }
}

/// The list's filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub jenis: Kind,
    pub status: StatusFilter,
    /// Matched against name, store, number and email; empty matches every lead.
    pub q: String,
}

/// One lead as *Prospek* shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: i64,
    pub kind: Kind,
    pub name: String,
    /// `+628…`.
    pub whatsapp: String,
    pub store_name: String,
    pub email: Option<String>,
    pub source: Option<String>,
    pub affiliate_code: Option<String>,
    pub status: String,
    pub notes: String,
    pub created_at: String,
    /// The last sign-up, or the first one for a row from before migration 0003.
    pub last_signup_at: String,
    pub last_download_at: Option<String>,
    /// [`trial_day`] of a trial lead that downloaded; `None` otherwise.
    pub trial_day: Option<i64>,
}

impl Row {
    /// Days left of the trial, for a trial lead that downloaded.
    pub fn days_left(&self) -> Option<i64> {
        self.trial_day.map(days_left)
    }

    /// The message stage for this lead today.
    pub fn stage(&self) -> &'static str {
        stage(self.kind, self.trial_day)
    }
}

/// The leads matching `filter`, in the order of ruling W11: running trials with the fewest days
/// left first, then trial leads that have not downloaded (newest sign-up first), then ended
/// trials (latest end first); waitlist leads newest sign-up first.
pub fn list(conn: &Connection, filter: &Filter, now: OffsetDateTime) -> rusqlite::Result<Vec<Row>> {
    let status_clause = match filter.status {
        StatusFilter::Aktif => "status IN ('baru', 'dihubungi', 'demo')",
        StatusFilter::Semua => "1 = 1",
        StatusFilter::Only(_) => "status = ?3",
    };
    let sql = format!(
        "{SELECT_ROW} WHERE kind = ?1 AND {status_clause}
           AND (?2 = '' OR name LIKE ?4 ESCAPE '\\' OR store_name LIKE ?4 ESCAPE '\\'
                OR whatsapp LIKE ?4 ESCAPE '\\' OR whatsapp LIKE ?5 ESCAPE '\\'
                OR email LIKE ?4 ESCAPE '\\')"
    );
    let q = filter.q.trim();
    let pattern = format!("%{}%", like_escaped(q));
    let number_pattern = local_number(q).map_or_else(|| pattern.clone(), |n| format!("%{n}%"));
    let mut statement = conn.prepare(&sql)?;
    let mut rows = statement
        .query_map(
            params![
                filter.jenis.code(),
                q,
                filter.status.code(),
                pattern,
                number_pattern
            ],
            |row| read_row(row, now),
        )?
        .collect::<rusqlite::Result<Vec<Row>>>()?;
    rows.sort_by(order);
    Ok(rows)
}

/// The columns [`read_row`] reads.
const SELECT_ROW: &str = "SELECT id, kind, name, whatsapp, store_name, email, source,
        affiliate_code, status, notes, created_at, COALESCE(last_signup_at, created_at),
        last_download_at
    FROM lead";

/// One [`SELECT_ROW`] row, with its trial day at `now`.
fn read_row(row: &rusqlite::Row<'_>, now: OffsetDateTime) -> rusqlite::Result<Row> {
    let kind: String = row.get(1)?;
    let kind = Kind::from_code(&kind).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            format!("unknown lead kind {kind:?}").into(),
        )
    })?;
    let last_download_at: Option<String> = row.get(12)?;
    let trial_day = match kind {
        Kind::Trial => last_download_at
            .as_deref()
            .and_then(|at| trial_day(at, now)),
        Kind::Waitlist => None,
    };
    Ok(Row {
        id: row.get(0)?,
        kind,
        name: row.get(2)?,
        whatsapp: row.get(3)?,
        store_name: row.get(4)?,
        email: row.get(5)?,
        source: row.get(6)?,
        affiliate_code: row.get(7)?,
        status: row.get(8)?,
        notes: row.get(9)?,
        created_at: row.get(10)?,
        last_signup_at: row.get(11)?,
        last_download_at,
        trial_day,
    })
}

/// `text` with `\`, `%` and `_` escaped for `LIKE … ESCAPE '\'`, so it matches literally.
fn like_escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// A number typed the local way (`0812-3456…`) as it is stored (`62812…`, without the `+`), so
/// a search for it finds the lead; `None` for any other text.
fn local_number(q: &str) -> Option<String> {
    let digits: String = q
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '.'))
        .collect();
    let rest = digits.strip_prefix('0')?;
    (!rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())).then(|| format!("62{rest}"))
}

/// The order of ruling W11 (see [`list`]); ties go by id, so the order is stable.
fn order(a: &Row, b: &Row) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    /// Trial leads: 0 running, 1 not downloaded, 2 ended.
    fn group(row: &Row) -> u8 {
        match row.trial_day {
            Some(day) if day <= TRIAL_DAYS => 0,
            None => 1,
            Some(_) => 2,
        }
    }
    if a.kind != b.kind {
        return if a.kind == Kind::Trial {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    if a.kind == Kind::Waitlist {
        return b
            .last_signup_at
            .cmp(&a.last_signup_at)
            .then(b.id.cmp(&a.id));
    }
    group(a).cmp(&group(b)).then_with(|| match group(a) {
        0 => a
            .days_left()
            .cmp(&b.days_left())
            .then(a.last_download_at.cmp(&b.last_download_at))
            .then(a.id.cmp(&b.id)),
        1 => b
            .last_signup_at
            .cmp(&a.last_signup_at)
            .then(b.id.cmp(&a.id)),
        _ => b
            .last_download_at
            .cmp(&a.last_download_at)
            .then(b.id.cmp(&a.id)),
    })
}

/// The lead `lead_id`, or `None`.
pub fn find(conn: &Connection, lead_id: i64, now: OffsetDateTime) -> rusqlite::Result<Option<Row>> {
    conn.query_row(&format!("{SELECT_ROW} WHERE id = ?1"), [lead_id], |row| {
        read_row(row, now)
    })
    .optional()
}

/// The admin log's subject for lead `lead_id` created at `created_at` (as stored, RFC 3339
/// UTC): `lead #<id> (dibuat <created_at>)`. Lead ids are reused after a deletion, so the id
/// alone could name two leads; the creation time is not personal data.
pub fn log_subject(lead_id: i64, created_at: &str) -> String {
    format!("lead #{lead_id} (dibuat {created_at})")
}

/// What [`update`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Updated {
    /// The status before.
    pub old_status: String,
    pub notes_changed: bool,
    /// The lead's `created_at`, for [`log_subject`].
    pub created_at: String,
}

/// Sets the status and notes of lead `lead_id` (and `updated_at`, when either changes). Returns
/// the old status, whether the notes changed and the lead's `created_at`, or `None` when there
/// is no such lead. `status` must be one of [`STATUSES`] (the table's `CHECK` refuses anything
/// else).
pub fn update(
    conn: &Connection,
    lead_id: i64,
    status: &str,
    notes: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<Option<Updated>> {
    let Some((old_status, old_notes, created_at)) = conn
        .query_row(
            "SELECT status, notes, created_at FROM lead WHERE id = ?1",
            [lead_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let notes_changed = old_notes != notes;
    if old_status != status || notes_changed {
        conn.execute(
            "UPDATE lead SET status = ?2, notes = ?3, updated_at = ?4 WHERE id = ?1",
            params![lead_id, status, notes, stored_time(now)?],
        )?;
    }
    Ok(Some(Updated {
        old_status,
        notes_changed,
        created_at,
    }))
}

/// Deletes lead `lead_id`; its download tokens go with it (`ON DELETE CASCADE`). Returns the
/// deleted lead's `created_at` (for [`log_subject`]), or `None` when there was no such lead.
pub fn delete(conn: &Connection, lead_id: i64) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "DELETE FROM lead WHERE id = ?1 RETURNING created_at",
        [lead_id],
        |row| row.get(0),
    )
    .optional()
}

/// Deletes every lead not in `beli` whose last sign-up (or first, for a row from before
/// migration 0003) is [`LEAD_RETENTION_MONTHS`] calendar months or more before `now`, and
/// returns how many went (ADR-0126 §5). Their download tokens go with them.
pub fn expire(conn: &Connection, now: OffsetDateTime) -> rusqlite::Result<usize> {
    let cutoff = stored_time(months_before(now, LEAD_RETENTION_MONTHS)?)?;
    conn.execute(
        "DELETE FROM lead
         WHERE status <> 'beli' AND COALESCE(last_signup_at, created_at) <= ?1",
        [cutoff],
    )
}

/// `now` (in UTC) `months` calendar months earlier; a day the earlier month lacks becomes its
/// last day (29 February 2028 less 12 months is 28 February 2027).
fn months_before(now: OffsetDateTime, months: u32) -> rusqlite::Result<OffsetDateTime> {
    let now = now.to_offset(UtcOffset::UTC);
    let date = now.date();
    let index =
        i64::from(date.year()) * 12 + i64::from(u8::from(date.month())) - 1 - i64::from(months);
    let failed = |error: time::error::ComponentRange| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(error))
    };
    let year = i32::try_from(index.div_euclid(12))
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    let month = time::Month::try_from(index.rem_euclid(12) as u8 + 1).map_err(failed)?;
    let day = date.day().min(month.length(year));
    let earlier = Date::from_calendar_date(year, month, day).map_err(failed)?;
    Ok(now.replace_date(earlier))
}

/// The message templates, in the order of [`STAGES`], as `(stage, text)`.
pub fn templates(conn: &Connection) -> rusqlite::Result<Vec<(String, String)>> {
    let mut statement = conn.prepare("SELECT stage, text FROM message_template")?;
    let mut all = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    all.sort_by_key(|(stage, _)| STAGES.iter().position(|known| known == stage));
    Ok(all)
}

/// Replaces the text of `stage`'s template; returns the old text, or `None` when the stage is
/// unknown. `text` must have passed [`check_template`].
pub fn set_template(
    conn: &Connection,
    stage: &str,
    text: &str,
    now: OffsetDateTime,
) -> rusqlite::Result<Option<String>> {
    let Some(old) = conn
        .query_row(
            "SELECT text FROM message_template WHERE stage = ?1",
            [stage],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    else {
        return Ok(None);
    };
    conn.execute(
        "UPDATE message_template SET text = ?2, updated_at = ?3 WHERE stage = ?1",
        params![stage, text, stored_time(now)?],
    )?;
    Ok(Some(old))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use time::macros::datetime;

    const SEEDED_HARI_7: &str = "Halo {nama}, masa coba SistemTokoBangunan di {toko} tinggal \
                                 {sisa_hari} hari. Ada yang ingin ditanyakan atau mau kami bantu \
                                 atur?";

    #[test]
    fn trial_day_counts_jakarta_dates() {
        let download = "2026-12-09T16:59:59Z"; // 23:59:59 WIB on 9 December
        assert_eq!(
            trial_day(download, datetime!(2026-12-09 16:59:59 UTC)),
            Some(1)
        );
        assert_eq!(
            trial_day(download, datetime!(2026-12-09 17:00:00 UTC)),
            Some(2)
        );
        // 17:00 UTC is already the next Jakarta day: a download then is day 1 until 17:00 UTC
        // the day after.
        let late = "2026-12-09T17:00:00Z";
        assert_eq!(trial_day(late, datetime!(2026-12-10 16:59:59 UTC)), Some(1));
        assert_eq!(trial_day(late, datetime!(2026-12-10 17:00:00 UTC)), Some(2));
        assert_eq!(
            trial_day(download, datetime!(2026-12-23 17:00:00 UTC)),
            Some(16)
        );
        // A clock behind the download still says day 1; an unreadable time says nothing.
        assert_eq!(
            trial_day(download, datetime!(2026-12-01 00:00:00 UTC)),
            Some(1)
        );
        assert_eq!(
            trial_day("kemarin", datetime!(2026-12-09 00:00:00 UTC)),
            None
        );
    }

    #[test]
    fn days_left_and_stage() {
        for (day, left, expected) in [
            (1, 14, "hari_1"),
            (2, 13, "hari_1"),
            (3, 12, "hari_3"),
            (6, 9, "hari_3"),
            (7, 8, "hari_7"),
            (11, 4, "hari_7"),
            (12, 3, "hari_12"),
            (13, 2, "hari_12"),
            (14, 1, "hari_14"),
            (15, 0, "setelah"),
            (40, 0, "setelah"),
        ] {
            assert_eq!(days_left(day), left, "day {day}");
            assert_eq!(stage(Kind::Trial, Some(day)), expected, "day {day}");
        }
        assert_eq!(days_left(0), 14);
        assert_eq!(stage(Kind::Trial, None), "hari_1");
        assert_eq!(stage(Kind::Waitlist, None), "waitlist");
        assert_eq!(stage(Kind::Waitlist, Some(7)), "waitlist");
    }

    #[test]
    fn fill_and_check_template() {
        assert_eq!(
            fill(SEEDED_HARI_7, "Bu Sri", "TB Sinar", Some(8)),
            "Halo Bu Sri, masa coba SistemTokoBangunan di TB Sinar tinggal 8 hari. Ada yang ingin \
             ditanyakan atau mau kami bantu atur?"
        );
        assert_eq!(fill("{sisa_hari} hari", "a", "b", None), "- hari");
        // One pass: a value that looks like a placeholder stays as typed.
        assert_eq!(
            fill("{nama} / {toko}", "{toko}", "{nama}", None),
            "{toko} / {nama}"
        );
        assert_eq!(fill("{nama}{nama}", "A", "", None), "AA");

        assert_eq!(check_template(SEEDED_HARI_7), Ok(()));
        assert_eq!(
            check_template("Halo {nama} dari {toko}, {sisa_hari}"),
            Ok(())
        );
        for bad in [
            "Halo {x}",
            "Halo {Nama}",
            "Diskon {50%",
            "Kurung tutup }",
            "{nama",
            "{{nama}}",
        ] {
            assert_eq!(check_template(bad), Err(UNKNOWN_PLACEHOLDER), "{bad}");
        }
        assert_eq!(
            UNKNOWN_PLACEHOLDER,
            "Hanya {nama}, {toko} dan {sisa_hari} yang bisa dipakai."
        );
        assert_eq!(check_template(""), Err(EMPTY_TEMPLATE));
        assert_eq!(check_template("  \n "), Err(EMPTY_TEMPLATE));
        assert_eq!(check_template(&"é".repeat(1000)), Ok(()));
        assert_eq!(check_template(&"é".repeat(1001)), Err(LONG_TEMPLATE));
    }

    #[test]
    fn wa_link_encodes() {
        assert_eq!(
            wa_link("+6281234567890", "Halo Bu & Pak #1"),
            "https://wa.me/6281234567890?text=Halo%20Bu%20%26%20Pak%20%231"
        );
        assert_eq!(
            wa_link("+6281234567890", "a-b._~é\n?=+"),
            "https://wa.me/6281234567890?text=a-b._~%C3%A9%0A%3F%3D%2B"
        );
    }

    fn insert_lead(
        conn: &Connection,
        kind: &str,
        whatsapp: &str,
        status: &str,
        created_at: &str,
        last_signup_at: Option<&str>,
    ) -> i64 {
        conn.query_row(
            "INSERT INTO lead (kind, name, whatsapp, store_name, consent_at, status, created_at,
                               last_signup_at)
             VALUES (?1, 'Nama', ?2, 'Toko', ?3, ?4, ?3, ?5) RETURNING id",
            params![kind, whatsapp, created_at, status, last_signup_at],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn count(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    #[test]
    fn expire_keeps_beli_and_recent() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let now = datetime!(2027-12-09 00:00:00 UTC);
        let old = insert_lead(
            &conn,
            "trial",
            "+6281200000001",
            "dihubungi",
            "2026-01-01T00:00:00Z",
            Some("2026-12-09T00:00:00Z"),
        );
        let recent = insert_lead(
            &conn,
            "trial",
            "+6281200000002",
            "baru",
            "2026-01-01T00:00:00Z",
            Some("2026-12-09T00:00:01Z"),
        );
        let beli = insert_lead(
            &conn,
            "waitlist",
            "+6281200000003",
            "beli",
            "2025-03-01T00:00:00Z",
            Some("2025-03-01T00:00:00Z"),
        );
        // A row from before migration 0003 counts from its first sign-up.
        let legacy = insert_lead(
            &conn,
            "waitlist",
            "+6281200000004",
            "baru",
            "2025-03-01T00:00:00Z",
            None,
        );
        conn.execute_batch(&format!(
            "INSERT INTO release (version, size_bytes, sha256, state, uploaded_at, state_changed_at)
             VALUES ('1.0.0', 1, 'x', 'publik', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
             INSERT INTO download_token (token_sha256, lead_id, release_id, created_at)
             VALUES ('t-old', {old}, 1, '2026-12-09T00:00:00Z'),
                    ('t-recent', {recent}, 1, '2026-12-09T00:00:01Z');"
        ))
        .unwrap();

        assert_eq!(expire(&conn, now).unwrap(), 2);
        let mut kept: Vec<i64> = conn
            .prepare("SELECT id FROM lead ORDER BY id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        kept.sort_unstable();
        assert_eq!(kept, [recent, beli]);
        assert!(!kept.contains(&legacy));
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM download_token WHERE token_sha256 = 't-old'"
            ),
            0
        );
        assert_eq!(count(&conn, "SELECT count(*) FROM download_token"), 1);
        assert_eq!(expire(&conn, now).unwrap(), 0);
    }

    #[test]
    fn expire_counts_calendar_months_on_a_leap_day() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        // Twelve months before 29 February 2028 is 28 February 2027.
        insert_lead(
            &conn,
            "trial",
            "+6281200000001",
            "baru",
            "2027-02-28T00:00:00Z",
            Some("2027-02-28T00:00:00Z"),
        );
        insert_lead(
            &conn,
            "trial",
            "+6281200000002",
            "baru",
            "2027-02-28T00:00:01Z",
            Some("2027-02-28T00:00:01Z"),
        );
        assert_eq!(
            expire(&conn, datetime!(2028-02-29 00:00:00 UTC)).unwrap(),
            1
        );
    }

    fn row(kind: Kind, id: i64, signup: &str, download: Option<&str>, now: OffsetDateTime) -> Row {
        Row {
            id,
            kind,
            name: format!("n{id}"),
            whatsapp: format!("+62812000000{id:02}"),
            store_name: String::new(),
            email: None,
            source: None,
            affiliate_code: None,
            status: "baru".into(),
            notes: String::new(),
            created_at: signup.into(),
            last_signup_at: signup.into(),
            last_download_at: download.map(str::to_owned),
            trial_day: download.and_then(|at| trial_day(at, now)),
        }
    }

    #[test]
    fn update_reports_the_old_status_and_whether_notes_changed() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let id = insert_lead(
            &conn,
            "trial",
            "+6281200000001",
            "baru",
            "2026-12-01T00:00:00Z",
            Some("2026-12-01T00:00:00Z"),
        );
        let now = datetime!(2026-12-09 03:00:00 UTC);
        let created_at = "2026-12-01T00:00:00Z".to_owned();
        assert_eq!(
            update(&conn, id, "dihubungi", "", now).unwrap(),
            Some(Updated {
                old_status: "baru".into(),
                notes_changed: false,
                created_at: created_at.clone(),
            })
        );
        assert_eq!(
            update(&conn, id, "dihubungi", "Minta demo", now).unwrap(),
            Some(Updated {
                old_status: "dihubungi".into(),
                notes_changed: true,
                created_at: created_at.clone(),
            })
        );
        let (status, notes, updated): (String, String, Option<String>) = conn
            .query_row(
                "SELECT status, notes, updated_at FROM lead WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (status.as_str(), notes.as_str(), updated.as_deref()),
            ("dihubungi", "Minta demo", Some("2026-12-09T03:00:00Z"))
        );
        assert_eq!(update(&conn, id + 1, "baru", "", now).unwrap(), None);
        assert_eq!(delete(&conn, id).unwrap(), Some(created_at));
        assert_eq!(delete(&conn, id).unwrap(), None);
        assert_eq!(
            log_subject(7, "2026-12-01T00:00:00Z"),
            "lead #7 (dibuat 2026-12-01T00:00:00Z)"
        );
    }

    #[test]
    fn templates_come_in_stage_order_and_can_be_replaced() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let all = templates(&conn).unwrap();
        assert_eq!(
            all.iter()
                .map(|(stage, _)| stage.as_str())
                .collect::<Vec<_>>(),
            STAGES
        );
        assert_eq!(all[2].1, SEEDED_HARI_7);
        let now = datetime!(2026-12-09 03:00:00 UTC);
        assert_eq!(
            set_template(&conn, "hari_7", "Baru {nama}", now).unwrap(),
            Some(SEEDED_HARI_7.to_owned())
        );
        assert_eq!(templates(&conn).unwrap()[2].1, "Baru {nama}");
        assert_eq!(set_template(&conn, "hari_8", "x", now).unwrap(), None);
    }

    #[test]
    fn row_stage_uses_the_trial_day() {
        let now = datetime!(2026-12-15 03:00:00 UTC);
        let r = row(
            Kind::Trial,
            1,
            "2026-12-09T03:00:00Z",
            Some("2026-12-09T03:00:00Z"),
            now,
        );
        assert_eq!(
            (r.trial_day, r.days_left(), r.stage()),
            (Some(7), Some(8), "hari_7")
        );
        let w = row(Kind::Waitlist, 2, "2026-12-09T03:00:00Z", None, now);
        assert_eq!((w.days_left(), w.stage()), (None, "waitlist"));
    }

    #[test]
    fn stage_and_status_codes_round_trip() {
        for stage in STAGES {
            assert_eq!(known_stage(stage), Some(stage));
            assert_ne!(stage_label(stage), "?");
        }
        for status in STATUSES {
            assert_eq!(StatusFilter::from_code(status), StatusFilter::Only(status));
            assert_ne!(status_label(status), "?");
        }
        assert_eq!(StatusFilter::from_code("semua"), StatusFilter::Semua);
        assert_eq!(StatusFilter::from_code("x"), StatusFilter::Aktif);
        assert_eq!(Kind::from_code("trial"), Some(Kind::Trial));
        assert_eq!(Kind::from_code("x"), None);
    }
}
