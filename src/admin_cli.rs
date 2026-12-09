//! The owner's command-line tools: `stb-web waitlist-export <file.csv>` and
//! `stb-web backup <dest.db>` (website plan 1, Task 5; RFC-0001), and the licence server
//! commands `licence-create`, `licence-show`, `licence-change`, `licence-block`,
//! `licence-sign-request` (ADR-0105 §6; RFC-0006 *The website*; plan 27 Task 7),
//! `licence-unblock` (ADR-0108; plan 29 Task 3) and
//! `licence-open`, which checks a licence or notice text with the public key (ruling Z25),
//! and the back-office account commands `admin-create`, `admin-reset-password` and
//! `admin-reset-totp` (ADR-0124 §1; RFC-0008 §2; website plan 2 Task 1), and `lead-expire`,
//! the daily 12-month cleanup of leads (ADR-0126 §5; plan 2 Task 5).
//!
//! Nothing here prints or logs lead data: callers report only counts and file paths. The
//! licence commands show a key's store and buyer to the operator who asked for that key, never
//! its WhatsApp number, and never log anything about it. The account commands never print or
//! log a password; they print the new TOTP secret once, to the operator who is setting it up.

use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, TransactionBehavior};
use stb_licence::{LicenceEdition, LicenceError, LicenceKey, Opened, PublicKeyEntry, RequestCode};
use time::format_description::BorrowedFormatItem;
use time::format_description::well_known::Rfc3339;
use time::macros::{format_description, offset};
use time::{Date, Month, OffsetDateTime};

use crate::auth::{self, account, password, totp};
use crate::db::Db;
use crate::licence::issue::{self, IssueError};
use crate::licence::rules::{self, Decision, MOVES_PER_YEAR};
use crate::licence::{ActivationRow, How, KeyRow, NewKey, repo};
use crate::phone;
use crate::signer::{DEFAULT_KID, Signer};

/// Why an owner command failed.
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("database not found: {0}")]
    DatabaseNotFound(PathBuf),
    #[error("cannot open the database {path}: {source}")]
    Open {
        path: PathBuf,
        source: crate::db::DbError,
    },
    #[error("{0} already exists; choose a new file name")]
    DestinationExists(PathBuf),
    #[error("cannot write {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("the operating system gave no random bytes: {0}")]
    Random(#[source] getrandom::Error),
    #[error(
        "the store name must be 1 to 100 characters with no line breaks, tabs or other control \
         characters (the licence carries it)"
    )]
    StoreName,
    #[error("--whatsapp is not an Indonesian mobile number")]
    Whatsapp,
    #[error("no licence key {0} is stored")]
    UnknownKey(String),
    #[error("the key {0} is blocked; nothing is signed for it")]
    Blocked(String),
    #[error("not a request code: {0}")]
    RequestCode(#[source] LicenceError),
    #[error(
        "unreadable: the request code carries neither part of the PC's fingerprint, so the PC \
         cannot be recognised; nothing is recorded"
    )]
    UnreadablePc,
    #[error(
        "limit reached: {moves} counted moves in the last 365 days (at most {MOVES_PER_YEAR}); \
         nothing is recorded. Add --force to go beyond the limit as support"
    )]
    LimitReached { moves: u32 },
    #[error(
        "activation {act} is recorded but its licence could not be signed: {source}. Run the \
         same command again once the signer answers: it signs the same activation and counts \
         nothing more"
    )]
    Sign {
        act: i64,
        #[source]
        source: IssueError,
    },
    #[error(
        "activation {act} is recorded and its licence signed, but {path} could not be written: \
         {source}. Run the same command again (with a new file name if needed): it signs the \
         same activation and counts nothing more"
    )]
    NotWritten {
        act: i64,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} does not open with STB_LICENCE_PUBLIC_KEY: {source}")]
    NotOpened {
        path: PathBuf,
        #[source]
        source: LicenceError,
    },
    #[error("the username must be 3 to 32 characters of a-z, 0-9, '.', '_' and '-'")]
    Username,
    #[error("the username {0} is taken")]
    UsernameTaken(String),
    #[error("no account {0}")]
    UnknownUser(String),
    #[error("the password must have at least {} characters", password::MIN_CHARS)]
    PasswordTooShort,
    #[error("the two passwords differ")]
    PasswordMismatch,
    #[error(
        "the code is wrong or too late; nothing is saved. Delete the authenticator entry you \
         just added, then run the command again (it makes a new secret)"
    )]
    WrongCode,
    #[error("cannot read or write the terminal: {0}")]
    Terminal(#[source] std::io::Error),
    #[error("{0}")]
    Auth(#[from] auth::AuthError),
}

/// Byte-order mark written first, so Excel reads the file as UTF-8.
const BOM: &str = "\u{feff}";
/// Column names, in output order.
const HEADER: &str = "created_at,name,whatsapp,store_name,email,source,status";

/// Writes the waitlist (`kind = 'waitlist'`) as CSV to `out` and returns the number of rows.
///
/// UTF-8 with a BOM; the header line [`HEADER`]; rows ordered by `created_at`, then `id`; lines
/// end in CRLF (RFC 4180). Every field is quoted with `"` doubled, NULL is an empty field, and a
/// field starting with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'` so a
/// spreadsheet does not run it as a formula (stored WhatsApp numbers start with `+`, so they get
/// it too). One `SELECT`, so the rows are a consistent snapshot. A database error is returned
/// as an [`std::io::Error`].
pub fn export_waitlist_csv(conn: &Connection, out: &mut impl Write) -> std::io::Result<usize> {
    let mut stmt = conn
        .prepare(
            "SELECT created_at, name, whatsapp, store_name, email, source, status FROM lead
             WHERE kind = 'waitlist'
             ORDER BY created_at, id",
        )
        .map_err(std::io::Error::other)?;
    let mut rows = stmt.query([]).map_err(std::io::Error::other)?;

    write!(out, "{BOM}{HEADER}\r\n")?;
    let mut count = 0;
    while let Some(row) = rows.next().map_err(std::io::Error::other)? {
        for column in 0..7 {
            if column > 0 {
                out.write_all(b",")?;
            }
            let value: Option<String> = row.get(column).map_err(std::io::Error::other)?;
            write_field(out, value.as_deref().unwrap_or(""))?;
        }
        out.write_all(b"\r\n")?;
        count += 1;
    }
    Ok(count)
}

/// Writes one quoted CSV field, formula-neutralised (see [`export_waitlist_csv`]).
fn write_field(out: &mut impl Write, value: &str) -> std::io::Result<()> {
    let formula = matches!(
        value.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    );
    let prefix = if formula { "'" } else { "" };
    write!(out, "\"{prefix}{}\"", value.replace('"', "\"\""))
}

/// Copies the whole database behind `conn` into the database file at `dest` (created if
/// missing), with SQLite's online backup API. The copy is made in one step, so it is a
/// consistent snapshot even while the server is writing.
pub fn backup_to(conn: &Connection, dest: &Path) -> rusqlite::Result<()> {
    let mut copy = Connection::open(dest)?;
    let backup = Backup::new(conn, &mut copy)?;
    match backup.step(-1)? {
        StepResult::Done => Ok(()),
        // `step(-1)` copies every page, so `More` cannot happen; `Busy` and `Locked` mean
        // another connection held a lock the copy needed.
        _ => Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("the database is busy; try the backup again".to_string()),
        )),
    }
}

/// Opens the owner's database at `path` (applying migrations), which must already exist: a
/// mistyped `STB_DATABASE_PATH` must not create an empty database that is then exported or
/// backed up as if it were the real one. Only `serve` creates the database.
pub fn open_existing_database(path: &Path) -> Result<Db, AdminError> {
    if !path.is_file() {
        return Err(AdminError::DatabaseNotFound(path.to_path_buf()));
    }
    Db::open(path).map_err(|error| AdminError::Open {
        path: path.to_path_buf(),
        source: error,
    })
}

/// `waitlist-export`: writes the waitlist CSV to `file` (replacing it if it exists) and returns
/// the number of rows. On failure the partly written file is removed.
pub fn waitlist_export(db: &Db, file: &Path) -> Result<usize, AdminError> {
    let io_error = |source| AdminError::Io {
        path: file.to_path_buf(),
        source,
    };
    let write = || -> std::io::Result<usize> {
        let mut out = std::io::BufWriter::new(std::fs::File::create(file)?);
        let rows = export_waitlist_csv(&db.lock_blocking(), &mut out)?;
        out.into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        Ok(rows)
    };
    write().map_err(|error| {
        let _ = std::fs::remove_file(file);
        io_error(error)
    })
}

/// `backup`: copies the database to `dest`, which must not exist yet, so an older backup is
/// never overwritten by a typo. On failure the new file is removed.
pub fn backup(db: &Db, dest: &Path) -> Result<(), AdminError> {
    // Creating the file with `create_new` reserves the name atomically: no other process can
    // slip a file in between the check and the copy.
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
    {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(AdminError::DestinationExists(dest.to_path_buf()));
        }
        Err(source) => {
            return Err(AdminError::Io {
                path: dest.to_path_buf(),
                source,
            });
        }
    }
    backup_to(&db.lock_blocking(), dest).map_err(|error| {
        let _ = std::fs::remove_file(dest);
        AdminError::from(error)
    })
}

/// `lead-expire`: deletes the leads past retention ([`crate::prospek::expire`], ADR-0126 §5) and
/// writes one `admin_log` row (`lead_expire`, no user) with the count only, in one
/// transaction. Returns the count; never any lead data.
pub fn lead_expire(db: &Db, now: OffsetDateTime) -> Result<usize, AdminError> {
    let mut conn = db.lock_blocking();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let deleted = crate::prospek::expire(&tx, now)?;
    auth::log::write(
        &tx,
        &auth::stored_time(now)?,
        None,
        "lead_expire",
        "lead",
        None,
        Some(&serde_json::json!({ "deleted": deleted })),
    )?;
    tx.commit()?;
    Ok(deleted)
}

// ---- Licence server commands (ADR-0105 §6) ---------------------------------------------------

/// How a date is typed and shown: `YYYY-MM-DD`.
const DAY: &[BorrowedFormatItem<'static>] = format_description!("[year]-[month]-[day]");

/// What `licence-create` is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOptions {
    /// `--edition lite|standard|pro`.
    pub edition: LicenceEdition,
    /// `--store <name>`: the name the licence carries.
    pub store: String,
    /// `--buyer <name>`.
    pub buyer: Option<String>,
    /// `--whatsapp <number>`, as typed; stored normalised to `+628…`.
    pub whatsapp: Option<String>,
    /// `--update-until YYYY-MM-DD`; [`default_update_until`] when absent.
    pub update_until: Option<Date>,
}

/// A licence server command and its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenceCommand {
    /// `licence-create --edition <e> --store <name> [--buyer <name>] [--whatsapp <no>]
    /// [--update-until YYYY-MM-DD]`.
    Create(KeyOptions),
    /// `licence-show <key>`.
    Show(LicenceKey),
    /// `licence-change <key> [--edition <e>] [--update-until YYYY-MM-DD]`, at least one.
    Change {
        key: LicenceKey,
        edition: Option<LicenceEdition>,
        update_until: Option<Date>,
    },
    /// `licence-block <key>`.
    Block(LicenceKey),
    /// `licence-unblock <key>` (ADR-0108).
    Unblock(LicenceKey),
    /// `licence-sign-request <code> <out.lic> [--force]`.
    SignRequest {
        code: String,
        out: PathBuf,
        force: bool,
    },
    /// `licence-open <file>`.
    Open(PathBuf),
}

impl LicenceCommand {
    /// Reads a licence command: `args[0]` is its name. Options come after the positional
    /// arguments, each at most once, in any order. A key is read as a store may type it (any
    /// case, dashes optional). The request code is read later, by [`licence_sign_request`].
    /// Anything else is an error naming it.
    pub fn parse(args: &[&str]) -> Result<LicenceCommand, String> {
        match args {
            ["licence-create", options @ ..] => {
                let mut flags = Flags::parse(
                    options,
                    &[
                        "--edition",
                        "--store",
                        "--buyer",
                        "--whatsapp",
                        "--update-until",
                    ],
                )?;
                Ok(LicenceCommand::Create(KeyOptions {
                    edition: edition(&flags.required("--edition")?)?,
                    store: flags.required("--store")?,
                    buyer: flags.take("--buyer"),
                    whatsapp: flags.take("--whatsapp"),
                    update_until: flags.take("--update-until").map(|t| day(&t)).transpose()?,
                }))
            }
            ["licence-show", key] => Ok(LicenceCommand::Show(licence_key(key)?)),
            ["licence-change", key, options @ ..] => {
                let key = licence_key(key)?;
                let mut flags = Flags::parse(options, &["--edition", "--update-until"])?;
                let edition = flags.take("--edition").map(|t| edition(&t)).transpose()?;
                let update_until = flags.take("--update-until").map(|t| day(&t)).transpose()?;
                if edition.is_none() && update_until.is_none() {
                    return Err("give --edition or --update-until (or both)".into());
                }
                Ok(LicenceCommand::Change {
                    key,
                    edition,
                    update_until,
                })
            }
            ["licence-block", key] => Ok(LicenceCommand::Block(licence_key(key)?)),
            ["licence-unblock", key] => Ok(LicenceCommand::Unblock(licence_key(key)?)),
            ["licence-open", file] => Ok(LicenceCommand::Open(PathBuf::from(file))),
            ["licence-sign-request", code, out, rest @ ..] => {
                let force = match rest {
                    [] => false,
                    ["--force"] => true,
                    _ => return Err(format!("unexpected arguments: {}", rest.join(" "))),
                };
                Ok(LicenceCommand::SignRequest {
                    code: (*code).to_owned(),
                    out: PathBuf::from(out),
                    force,
                })
            }
            [name, ..] => Err(format!("wrong arguments for {name}")),
            [] => Err("no command".into()),
        }
    }
}

/// `--flag value` pairs, each flag one of the allowed ones, at most once.
struct Flags(Vec<(String, String)>);

impl Flags {
    fn parse(args: &[&str], allowed: &[&str]) -> Result<Flags, String> {
        let mut flags: Vec<(String, String)> = Vec::new();
        let mut rest = args.iter();
        while let Some(&flag) = rest.next() {
            if !allowed.contains(&flag) {
                return Err(format!("unknown option {flag}"));
            }
            let value = rest.next().ok_or_else(|| format!("{flag} needs a value"))?;
            if flags.iter().any(|(name, _)| name == flag) {
                return Err(format!("{flag} given twice"));
            }
            flags.push((flag.to_owned(), (*value).to_owned()));
        }
        Ok(Flags(flags))
    }

    fn take(&mut self, flag: &str) -> Option<String> {
        let at = self.0.iter().position(|(name, _)| name == flag)?;
        Some(self.0.swap_remove(at).1)
    }

    fn required(&mut self, flag: &str) -> Result<String, String> {
        self.take(flag).ok_or_else(|| format!("{flag} is required"))
    }
}

fn licence_key(text: &str) -> Result<LicenceKey, String> {
    LicenceKey::parse(text).map_err(|error| format!("not a licence key: {text} ({error})"))
}

fn edition(text: &str) -> Result<LicenceEdition, String> {
    repo::edition_of(&text.to_ascii_lowercase())
        .ok_or_else(|| format!("--edition must be lite, standard or pro, not {text}"))
}

fn day(text: &str) -> Result<Date, String> {
    Date::parse(text, DAY).map_err(|_| format!("not a YYYY-MM-DD date: {text}"))
}

/// A new licence key from 12 bytes of the operating system's random source (ADR-0105 §8).
pub fn new_licence_key() -> Result<LicenceKey, AdminError> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).map_err(AdminError::Random)?;
    Ok(LicenceKey::from_random(bytes))
}

/// The default update-until of a new key: twelve months after today in Jakarta (WIB, UTC+7),
/// the day the owner sells it (BRD §9.2, `brd-sistemtokobangunan-1.0.md:170`; ADR-0105 §6).
/// A 29 February gives 28 February of the next year.
pub fn default_update_until(now: OffsetDateTime) -> Date {
    let today = now.to_offset(offset!(+7)).date();
    let year = today.year() + 1;
    Date::from_calendar_date(year, today.month(), today.day())
        .or_else(|_| Date::from_calendar_date(year, Month::February, 28))
        .unwrap_or(today)
}

/// The warning for an update-until before today in Jakarta (a typo in the year, most likely);
/// the command still proceeds (ruling Z25). `None` for today or later.
pub fn past_update_until_warning(update_until: Date, now: OffsetDateTime) -> Option<String> {
    let today = now.to_offset(offset!(+7)).date();
    (update_until < today).then(|| {
        format!(
            "warning: update-until {} is before today ({}); the licence runs no release made \
             after it",
            shown_day(update_until),
            shown_day(today)
        )
    })
}

/// `licence-create`: stores `key` with `options` at `now` and returns the row. The store name
/// and buyer are trimmed (a blank buyer is none); the WhatsApp number is normalised to
/// `+628…`. A store name the licence could not carry is refused before anything is written
/// ([`issue::is_signable`]).
pub fn licence_create(
    db: &Db,
    options: &KeyOptions,
    key: LicenceKey,
    now: OffsetDateTime,
) -> Result<KeyRow, AdminError> {
    let now = issue::utc_second(now);
    let whatsapp = options
        .whatsapp
        .as_deref()
        .map(phone::normalize_id_mobile)
        .transpose()
        .map_err(|_| AdminError::Whatsapp)?;
    let new = NewKey {
        key,
        buyer_name: options
            .buyer
            .as_deref()
            .map(str::trim)
            .filter(|buyer| !buyer.is_empty())
            .map(str::to_owned),
        whatsapp,
        store_name: options.store.trim().to_owned(),
        edition: options.edition,
        update_until: options
            .update_until
            .unwrap_or_else(|| default_update_until(now)),
        note: None,
    };
    let row = KeyRow {
        id: 0,
        key: new.key.clone(),
        buyer_name: new.buyer_name.clone(),
        whatsapp: new.whatsapp.clone(),
        store_name: new.store_name.clone(),
        edition: new.edition,
        update_until: new.update_until,
        created_at: now,
        changed_at: None,
        blocked_at: None,
        note: None,
    };
    if !issue::is_signable(&row) {
        return Err(AdminError::StoreName);
    }
    let id = repo::create_key(&db.lock_blocking(), &new, now)?;
    Ok(KeyRow { id, ..row })
}

/// `licence-show`: the key, its activations (oldest first) and its counted moves in the last
/// 365 days at `now`, as text for the operator. Times are UTC. Never the WhatsApp number.
pub fn licence_show(db: &Db, key: &LicenceKey, now: OffsetDateTime) -> Result<String, AdminError> {
    let mut conn = db.lock_blocking();
    // One read transaction: the key, its activations and the count are one snapshot.
    let tx = conn.transaction()?;
    let row = find(&tx, key)?;
    let activations = repo::activations_of(&tx, row.id)?;
    let moves = repo::counted_moves_since(&tx, row.id, now - rules::MOVE_WINDOW)?;
    drop(tx);

    let mut text = String::new();
    let mut line = |label: &str, value: &str| text.push_str(&format!("{label:<14}{value}\n"));
    line("key", row.key.as_str());
    line("store", &row.store_name);
    line("buyer", row.buyer_name.as_deref().unwrap_or("-"));
    line("edition", row.edition.code());
    line("update until", &shown_day(row.update_until));
    line("created", &shown_time(Some(row.created_at)));
    line("changed", &shown_time(row.changed_at));
    let blocked = row
        .blocked_at
        .map_or_else(|| "no".to_owned(), |at| shown_time(Some(at)));
    line("blocked", &blocked);
    text.push_str(&format!(
        "counted moves in the last 365 days: {moves} of {MOVES_PER_YEAR}\n"
    ));
    if activations.is_empty() {
        text.push_str("activations: none\n");
    } else {
        text.push_str("activations (times in UTC):\n");
        for activation in &activations {
            text.push_str(&activation_line(activation));
        }
    }
    Ok(text)
}

/// One activation for [`licence_show`].
fn activation_line(activation: &ActivationRow) -> String {
    let part = |part: &str| if part.is_empty() { "-" } else { part }.to_owned();
    let state = match activation.revoked_at {
        Some(at) => format!("revoked {}", shown_time(Some(at))),
        None => "active".to_owned(),
    };
    format!(
        "  act {:<6} {:<12} {:<11} activated {}  signed {}  {state}  parts {} {}\n",
        activation.act,
        activation.how.code(),
        if activation.counted {
            "counted"
        } else {
            "not counted"
        },
        shown_time(Some(activation.activated_at)),
        shown_time(activation.signed_at),
        part(&activation.fp[0]),
        part(&activation.fp[1]),
    )
}

fn shown_day(date: Date) -> String {
    date.format(DAY).unwrap_or_else(|_| date.to_string())
}

/// A stored time as `licence-show` shows it: RFC 3339 in UTC to the second, `-` for none.
pub fn shown_time(at: Option<OffsetDateTime>) -> String {
    at.map_or_else(
        || "-".to_owned(),
        |at| {
            issue::utc_second(at)
                .format(&Rfc3339)
                .unwrap_or_else(|_| at.to_string())
        },
    )
}

/// The key `key`, or [`AdminError::UnknownKey`].
fn find(conn: &Connection, key: &LicenceKey) -> Result<KeyRow, AdminError> {
    repo::find_key(conn, key)?.ok_or_else(|| AdminError::UnknownKey(key.as_str().to_owned()))
}

/// `licence-change`: sets the key's edition and/or update-until and `changed_at` at `now`
/// ([`repo::change_key`], which refuses an empty change), so the store's next daily check or
/// 'Perbarui lisensi' brings a newly signed licence (ADR-0104). Returns the key as stored.
pub fn licence_change(
    db: &Db,
    key: &LicenceKey,
    edition: Option<LicenceEdition>,
    update_until: Option<Date>,
    now: OffsetDateTime,
) -> Result<KeyRow, AdminError> {
    let mut conn = db.lock_blocking();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row = find(&tx, key)?;
    repo::change_key(&tx, row.id, edition, update_until, issue::utc_second(now))?;
    let row = find(&tx, key)?;
    tx.commit()?;
    Ok(row)
}

/// `licence-block`: blocks the key at `now` (a refund): the API refuses it from then on and its
/// PC gets a blocked notice at its next daily check. Returns the key as stored and whether it
/// was blocked now (`false`: it already was, and keeps its first time).
pub fn licence_block(
    db: &Db,
    key: &LicenceKey,
    now: OffsetDateTime,
) -> Result<(KeyRow, bool), AdminError> {
    let mut conn = db.lock_blocking();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row = find(&tx, key)?;
    if row.blocked_at.is_some() {
        return Ok((row, false));
    }
    repo::block_key(&tx, row.id, issue::utc_second(now))?;
    let row = find(&tx, key)?;
    tx.commit()?;
    Ok((row, true))
}

/// `licence-unblock` (ADR-0108, ruling F4): in one `Immediate` transaction, clears the key's
/// block and sets `changed_at` at `now`, so the blocked PC's next daily check or 'Perbarui
/// lisensi' brings a newly signed licence and its read-only lock lifts (ADR-0104). Returns the
/// key as stored and the block time it cleared; `None` when the key was not blocked, and then
/// nothing changes.
pub fn licence_unblock(
    db: &Db,
    key: &LicenceKey,
    now: OffsetDateTime,
) -> Result<(KeyRow, Option<OffsetDateTime>), AdminError> {
    let mut conn = db.lock_blocking();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row = find(&tx, key)?;
    let Some(blocked_at) = row.blocked_at else {
        return Ok((row, None));
    };
    repo::unblock_key(&tx, row.id, issue::utc_second(now))?;
    let row = find(&tx, key)?;
    tx.commit()?;
    Ok((row, Some(blocked_at)))
}

/// What `licence-sign-request` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub key: LicenceKey,
    /// The activation the licence is for.
    pub act: i64,
    /// The rule that applied.
    pub decision: Decision,
    /// How the activation is recorded: `request_code`, `support` for a move beyond the limit,
    /// or (for the same PC) as it was first recorded.
    pub how: How,
}

/// `licence-sign-request`: signs a store's request code into the licence file `out` (FR-M19-04,
/// ADR-0105 §3 and §6).
///
/// The code is read with [`RequestCode::parse`]; a code with neither part is refused
/// ([`AdminError::UnreadablePc`]). `out` is created first, mode 0600, and never over an existing
/// file. Then one `Immediate` transaction: the key (unknown or blocked is refused, `force` or
/// not) and [`repo::activate`] with `how = request_code`; a move refused for the limit is, with
/// `force`, run again beyond it with `how = support` (so `support` marks exactly the moves the
/// limit would have refused). A refusal writes nothing. After the commit the licence is signed
/// through `signer`, checked with `public_key` ([`issue::signed_licence`]) and written to `out`.
/// On any failure `out` is removed; a signing failure after the commit leaves the activation
/// recorded, and running the command again signs it as the same PC, counting nothing more.
pub fn licence_sign_request(
    db: &Db,
    signer: &dyn Signer,
    public_key: &[u8; 32],
    code: &str,
    out: &Path,
    force: bool,
    now: OffsetDateTime,
) -> Result<SignedRequest, AdminError> {
    let now = issue::utc_second(now);
    let (key, fp) = RequestCode::parse(code).map_err(AdminError::RequestCode)?;
    if fp.iter().all(String::is_empty) {
        return Err(AdminError::UnreadablePc);
    }
    // `create_new` reserves the name atomically, like `backup`.
    let file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(AdminError::DestinationExists(out.to_path_buf()));
        }
        Err(source) => {
            return Err(AdminError::Io {
                path: out.to_path_buf(),
                source,
            });
        }
    };
    let result = sign_request_into(db, signer, public_key, &key, &fp, file, out, force, now);
    if result.is_err() {
        let _ = std::fs::remove_file(out);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn sign_request_into(
    db: &Db,
    signer: &dyn Signer,
    public_key: &[u8; 32],
    key: &LicenceKey,
    fp: &[String; 2],
    mut file: std::fs::File,
    out: &Path,
    force: bool,
    now: OffsetDateTime,
) -> Result<SignedRequest, AdminError> {
    let (row, activation, decision) = {
        let mut conn = db.lock_blocking();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = find(&tx, key)?;
        if row.blocked_at.is_some() {
            return Err(AdminError::Blocked(key.as_str().to_owned()));
        }
        let mut activated = repo::activate(&tx, row.id, fp, How::RequestCode, false, now)?;
        if activated.decision == Decision::LimitReached && force {
            activated = repo::activate(&tx, row.id, fp, How::Support, true, now)?;
        }
        let act = match (activated.decision, activated.act) {
            (_, Some(act)) => act,
            (Decision::LimitReached, None) => {
                let moves = repo::counted_moves_since(&tx, row.id, now - rules::MOVE_WINDOW)?;
                return Err(AdminError::LimitReached { moves });
            }
            (Decision::UnreadablePc, None) => return Err(AdminError::UnreadablePc),
            // `activate` gives an `act` for every other decision.
            (_, None) => return Err(rusqlite::Error::QueryReturnedNoRows.into()),
        };
        let activation =
            repo::find_activation(&tx, act)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        tx.commit()?;
        (row, activation, activated.decision)
    };
    let text =
        issue::signed_licence(signer, public_key, &row, &activation, now).map_err(|source| {
            AdminError::Sign {
                act: activation.act,
                source,
            }
        })?;
    // Committed and signed: a failure from here on must say so (ruling Z25).
    let not_written = |source| AdminError::NotWritten {
        act: activation.act,
        path: out.to_path_buf(),
        source,
    };
    file.write_all(format!("{text}\n").as_bytes())
        .map_err(not_written)?;
    file.sync_all().map_err(not_written)?;
    Ok(SignedRequest {
        key: row.key,
        act: activation.act,
        decision,
        how: activation.how,
    })
}

/// The largest file `licence-open` reads; a licence text is under 2 KiB.
const MAX_SEALED: u64 = 64 * 1024;

/// `licence-open`: reads the licence or notice text in `file`, opens it with the crate's
/// [`stb_licence::open`] and `public_key` as `kid` 1 (the app's own check), and gives its fields
/// as text. A file over 64 KiB is refused as damaged.
pub fn licence_open(file: &Path, public_key: &[u8; 32]) -> Result<String, AdminError> {
    let io_error = |source| AdminError::Io {
        path: file.to_path_buf(),
        source,
    };
    let mut text = String::new();
    std::fs::File::open(file)
        .map_err(io_error)?
        .take(MAX_SEALED + 1)
        .read_to_string(&mut text)
        .map_err(io_error)?;
    let not_opened = |source| AdminError::NotOpened {
        path: file.to_path_buf(),
        source,
    };
    if text.len() as u64 > MAX_SEALED {
        return Err(not_opened(LicenceError::Damaged));
    }
    let keys = [PublicKeyEntry {
        kid: DEFAULT_KID,
        key: *public_key,
    }];
    let opened = stb_licence::open(&text, &keys).map_err(not_opened)?;
    let mut shown = String::new();
    let mut line = |label: &str, value: &str| shown.push_str(&format!("{label:<14}{value}\n"));
    match opened {
        Opened::Licence(licence) => {
            let part = |part: &str| if part.is_empty() { "-" } else { part }.to_owned();
            line("kind", "licence");
            line("key", &licence.key);
            line("store", &licence.store);
            line("edition", licence.edition.code());
            line("flags", &licence.flags.join(" "));
            line("max users", &licence.max_users.to_string());
            line("devices", &licence.devices.to_string());
            line("issued", &shown_time(Some(licence.issued)));
            line("update until", &shown_day(licence.update_until));
            line("act", &licence.act.to_string());
            line(
                "parts",
                &format!("{} {}", part(&licence.fp[0]), part(&licence.fp[1])),
            );
        }
        Opened::Notice(notice) => {
            let kind = match notice.kind {
                stb_licence::NoticeKind::Moved => "notice moved",
                stb_licence::NoticeKind::Blocked => "notice blocked",
            };
            line("kind", kind);
            line("key", &notice.key);
            line("act", &notice.act.to_string());
            line("at", &shown_time(Some(notice.at)));
        }
    }
    Ok(shown)
}

// ---- Back-office account commands (ADR-0124 §1) -----------------------------------------------

/// Where the account commands read a password (without echo) and a line (the TOTP code).
/// `main` reads the terminal (ruling W1); tests script the answers.
pub trait Prompt {
    /// Shows `label` and reads a line that is not echoed.
    fn secret(&mut self, label: &str) -> io::Result<String>;
    /// Shows `label` and reads a line.
    fn line(&mut self, label: &str) -> io::Result<String>;
}

/// `admin-create <username>`: asks for the password twice, writes the TOTP `secret` to `out` as
/// Base32 and as an `otpauth://` line, asks for one code and saves the account only if the code
/// is right (ADR-0124 §1), with an `akun_buat` admin-log row in the same transaction.
///
/// `now` is when the command started; the code is checked at `now` plus the time spent at the
/// prompts, so a slow operator is not refused for the clock having moved on. `main` makes
/// `secret` with [`totp::new_secret`] (ruling W2).
pub fn admin_create(
    db: &Db,
    username: &str,
    secret: [u8; 20],
    prompt: &mut dyn Prompt,
    out: &mut dyn Write,
    now: OffsetDateTime,
) -> Result<(), AdminError> {
    let started = Instant::now();
    if !account::valid_username(username) {
        return Err(AdminError::Username);
    }
    if account::by_name(&db.lock_blocking(), username)?.is_some() {
        return Err(AdminError::UsernameTaken(username.to_owned()));
    }
    let password = new_password(prompt)?;
    show_secret(out, username, &secret)?;
    let step = confirm_code(prompt, &secret, now, started)?;
    let phc = password::hash(&password)?;
    let now = now + started.elapsed();

    let mut conn = db.lock_blocking();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let id = account::create(&tx, username, &phc, &secret, step, now).map_err(|error| {
        // Made by another run between the check above and now.
        if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
            AdminError::UsernameTaken(username.to_owned())
        } else {
            AdminError::Sqlite(error)
        }
    })?;
    let after = serde_json::json!({ "id": id, "username": username, "role": "owner" });
    auth::log::write(
        &tx,
        &auth::stored_time(now)?,
        None,
        "akun_buat",
        username,
        None,
        Some(&after),
    )?;
    tx.commit()?;
    Ok(())
}

/// `admin-reset-password <username>`: asks for the new password twice, stores its hash, ends
/// the account's sessions and logs `akun_reset_sandi`, in one transaction.
pub fn admin_reset_password(
    db: &Db,
    username: &str,
    prompt: &mut dyn Prompt,
    now: OffsetDateTime,
) -> Result<(), AdminError> {
    let started = Instant::now();
    let user = find_account(db, username)?;
    let password = new_password(prompt)?;
    let phc = password::hash(&password)?;
    let now = now + started.elapsed();

    let mut conn = db.lock_blocking();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    account::set_password(&tx, user.id, &phc)?;
    auth::log::write(
        &tx,
        &auth::stored_time(now)?,
        None,
        "akun_reset_sandi",
        username,
        None,
        None,
    )?;
    tx.commit()?;
    Ok(())
}

/// `admin-reset-totp <username>` (a lost phone): shows the new `secret` like
/// [`admin_create`], asks for one code from it, then stores it, ends the account's sessions and
/// logs `akun_reset_totp`, in one transaction. A wrong code changes nothing.
pub fn admin_reset_totp(
    db: &Db,
    username: &str,
    secret: [u8; 20],
    prompt: &mut dyn Prompt,
    out: &mut dyn Write,
    now: OffsetDateTime,
) -> Result<(), AdminError> {
    let started = Instant::now();
    let user = find_account(db, username)?;
    show_secret(out, username, &secret)?;
    let step = confirm_code(prompt, &secret, now, started)?;
    let now = now + started.elapsed();

    let mut conn = db.lock_blocking();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    account::set_totp(&tx, user.id, &secret, step)?;
    auth::log::write(
        &tx,
        &auth::stored_time(now)?,
        None,
        "akun_reset_totp",
        username,
        None,
        None,
    )?;
    tx.commit()?;
    Ok(())
}

/// The account `username`, or [`AdminError::UnknownUser`].
fn find_account(db: &Db, username: &str) -> Result<account::AdminUser, AdminError> {
    account::by_name(&db.lock_blocking(), username)?
        .ok_or_else(|| AdminError::UnknownUser(username.to_owned()))
}

/// Asks for a new password twice: at least [`password::MIN_CHARS`] characters, both the same.
fn new_password(prompt: &mut dyn Prompt) -> Result<String, AdminError> {
    let password = prompt
        .secret(&format!(
            "New password (at least {} characters): ",
            password::MIN_CHARS
        ))
        .map_err(AdminError::Terminal)?;
    if password.chars().count() < password::MIN_CHARS {
        return Err(AdminError::PasswordTooShort);
    }
    let again = prompt
        .secret("The same password again: ")
        .map_err(AdminError::Terminal)?;
    if again != password {
        return Err(AdminError::PasswordMismatch);
    }
    Ok(password)
}

/// Writes the TOTP secret for the authenticator app: Base32 to type in, and the `otpauth://`
/// line for apps that take one.
fn show_secret(out: &mut dyn Write, username: &str, secret: &[u8]) -> Result<(), AdminError> {
    let b32 = auth::base32::encode(secret);
    writeln!(
        out,
        "TOTP secret for {username} (add it to the authenticator app as a time-based key):\n  \
         {b32}\nor as a link:\n  {}",
        totp::otpauth_uri(username, &b32)
    )
    .and_then(|()| out.flush())
    .map_err(AdminError::Terminal)
}

/// Asks for the code the app now shows and returns its step: the secret is confirmed. The code
/// is checked at the time it was typed: `started_at` plus the time since `started`.
fn confirm_code(
    prompt: &mut dyn Prompt,
    secret: &[u8],
    started_at: OffsetDateTime,
    started: Instant,
) -> Result<i64, AdminError> {
    let code = prompt
        .line("The 6-digit code the app shows: ")
        .map_err(AdminError::Terminal)?;
    let typed_at = started_at + started.elapsed();
    totp::verify(secret, &code, typed_at.unix_timestamp(), None).ok_or(AdminError::WrongCode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDbFile;
    use rusqlite::params;

    const BOM_AND_HEADER: &str =
        "\u{feff}created_at,name,whatsapp,store_name,email,source,status\r\n";

    /// One `lead` row; `email` and `source` may be NULL.
    struct Row<'a> {
        kind: &'a str,
        name: &'a str,
        whatsapp: &'a str,
        store_name: &'a str,
        email: Option<&'a str>,
        source: Option<&'a str>,
        created_at: &'a str,
    }

    fn row<'a>(name: &'a str, whatsapp: &'a str, created_at: &'a str) -> Row<'a> {
        Row {
            kind: "waitlist",
            name,
            whatsapp,
            store_name: "Toko Maju",
            email: None,
            source: None,
            created_at,
        }
    }

    fn insert(conn: &Connection, r: &Row) {
        conn.execute(
            "INSERT INTO lead (kind, name, whatsapp, store_name, email, consent_at, source, \
             created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?6)",
            params![
                r.kind,
                r.name,
                r.whatsapp,
                r.store_name,
                r.email,
                r.created_at,
                r.source
            ],
        )
        .unwrap();
    }

    fn export(conn: &Connection) -> (usize, String) {
        let mut out = Vec::new();
        let rows = export_waitlist_csv(conn, &mut out).unwrap();
        (rows, String::from_utf8(out).unwrap())
    }

    #[test]
    fn csv_has_header_and_rows() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            &row("Budi", "+6281234567890", "2026-11-09T01:00:00Z"),
        );
        insert(
            &conn,
            &row("Sari", "+6281234567891", "2026-11-09T02:00:00Z"),
        );

        let (rows, csv) = export(&conn);

        assert_eq!(rows, 2);
        assert!(csv.starts_with(BOM_AND_HEADER), "got {csv:?}");
        assert_eq!(csv.lines().count(), 3);
    }

    #[test]
    fn csv_quotes_and_neutralises_formulas() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            &row(
                "=HYPERLINK(\"x\")",
                "+6281234567890",
                "2026-11-09T01:00:00Z",
            ),
        );

        let (_, csv) = export(&conn);

        assert!(csv.contains(",\"'=HYPERLINK(\"\"x\"\")\","), "got {csv:?}");
    }

    #[test]
    fn csv_row_has_every_field_quoted_and_null_as_empty() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            &row("Budi", "+6281234567890", "2026-11-09T01:00:00Z"),
        );

        let (_, csv) = export(&conn);

        // The stored number starts with `+`, so it gets the leading `'` like any other field.
        assert_eq!(
            csv,
            format!(
                "{BOM_AND_HEADER}\"2026-11-09T01:00:00Z\",\"Budi\",\"'+6281234567890\",\
                 \"Toko Maju\",\"\",\"\",\"baru\"\r\n"
            )
        );
    }

    #[test]
    fn csv_neutralises_each_formula_prefix_in_any_field() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            &Row {
                kind: "waitlist",
                name: "+SUM(1)",
                whatsapp: "+6281234567890",
                store_name: "-1+1",
                email: Some("@x.co"),
                source: Some("=1"),
                created_at: "2026-11-09T01:00:00Z",
            },
        );

        let (_, csv) = export(&conn);

        assert!(
            csv.ends_with(
                ",\"'+SUM(1)\",\"'+6281234567890\",\"'-1+1\",\"'@x.co\",\"'=1\",\"baru\"\r\n"
            ),
            "got {csv:?}"
        );
    }

    #[test]
    fn csv_neutralises_leading_tab_and_carriage_return() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            &Row {
                store_name: "\r=1",
                ..row("\t=1", "+6281234567890", "2026-11-09T01:00:00Z")
            },
        );

        let (_, csv) = export(&conn);

        assert!(
            csv.contains(",\"'\t=1\",\"'+6281234567890\",\"'\r=1\","),
            "got {csv:?}"
        );
    }

    #[test]
    fn open_existing_database_refuses_a_missing_file_and_creates_nothing() {
        let file = TempDbFile::new("admin-open-missing");

        let result = open_existing_database(&file.0);

        assert!(
            matches!(&result, Err(AdminError::DatabaseNotFound(path)) if path == &file.0),
            "got {result:?}"
        );
        assert!(!file.0.exists());
    }

    #[test]
    fn open_existing_database_opens_an_existing_file() {
        let file = TempDbFile::new("admin-open-existing");
        drop(Db::open(&file.0).unwrap());

        let db = open_existing_database(&file.0).unwrap();

        let version: i64 = db
            .lock_blocking()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 3);
    }

    #[test]
    fn csv_keeps_ordinary_text_and_newlines_inside_quotes() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            &row(
                "Budi, \"Pak\"\nSantoso",
                "+6281234567890",
                "2026-11-09T01:00:00Z",
            ),
        );

        let (_, csv) = export(&conn);

        assert!(
            csv.contains(",\"Budi, \"\"Pak\"\"\nSantoso\","),
            "got {csv:?}"
        );
    }

    #[test]
    fn csv_has_only_waitlist_rows_ordered_by_created_at_then_id() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            &row("Ketiga", "+6281234567893", "2026-11-09T03:00:00Z"),
        );
        insert(
            &conn,
            &row("Pertama", "+6281234567891", "2026-11-09T01:00:00Z"),
        );
        insert(
            &conn,
            &Row {
                kind: "trial",
                ..row("Uji Coba", "+6281234567894", "2026-11-09T00:00:00Z")
            },
        );
        insert(
            &conn,
            &row("Kedua", "+6281234567892", "2026-11-09T01:00:00Z"),
        );

        let (rows, csv) = export(&conn);

        assert_eq!(rows, 3);
        let names: Vec<&str> = csv
            .lines()
            .skip(1)
            .map(|line| line.split(',').nth(1).unwrap())
            .collect();
        assert_eq!(names, ["\"Pertama\"", "\"Kedua\"", "\"Ketiga\""]);
    }

    #[test]
    fn csv_of_empty_waitlist_is_header_only() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();

        let (rows, csv) = export(&conn);

        assert_eq!(rows, 0);
        assert_eq!(csv, BOM_AND_HEADER);
    }

    #[test]
    fn backup_copy_is_readable() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            &row("Budi", "+6281234567890", "2026-11-09T01:00:00Z"),
        );
        insert(
            &conn,
            &row("Sari", "+6281234567891", "2026-11-09T02:00:00Z"),
        );
        let dest = TempDbFile::new("admin-backup-readable");

        backup_to(&conn, &dest.0).unwrap();

        let copy = Connection::open(&dest.0).unwrap();
        let rows: i64 = copy
            .query_row("SELECT count(*) FROM lead", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 2);
    }

    #[test]
    fn backup_writes_a_new_file_with_schema_version() {
        let db = Db::open_in_memory().unwrap();
        insert(
            &db.lock_blocking(),
            &row("Budi", "+6281234567890", "2026-11-09T01:00:00Z"),
        );
        let dest = TempDbFile::new("admin-backup-new");

        backup(&db, &dest.0).unwrap();

        let copy = Connection::open(&dest.0).unwrap();
        let (version, rows): (i64, i64) = copy
            .query_row(
                "SELECT (SELECT user_version FROM pragma_user_version), count(*) FROM lead",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((version, rows), (3, 1));
    }

    #[test]
    fn backup_refuses_an_existing_destination() {
        let db = Db::open_in_memory().unwrap();
        let dest = TempDbFile::new("admin-backup-exists");
        std::fs::write(&dest.0, b"older backup").unwrap();

        let result = backup(&db, &dest.0);

        assert!(
            matches!(&result, Err(AdminError::DestinationExists(path)) if path == &dest.0),
            "got {result:?}"
        );
        assert_eq!(std::fs::read(&dest.0).unwrap(), b"older backup");
    }

    #[test]
    fn waitlist_export_writes_the_file_and_counts_rows() {
        let db = Db::open_in_memory().unwrap();
        insert(
            &db.lock_blocking(),
            &row("Budi", "+6281234567890", "2026-11-09T01:00:00Z"),
        );
        let file = TempDbFile::new("admin-export");

        let rows = waitlist_export(&db, &file.0).unwrap();

        assert_eq!(rows, 1);
        let csv = std::fs::read_to_string(&file.0).unwrap();
        assert!(csv.starts_with(BOM_AND_HEADER));
        assert!(csv.contains("\"Budi\""));
    }

    #[test]
    fn waitlist_export_into_a_missing_directory_is_an_io_error() {
        let db = Db::open_in_memory().unwrap();
        let file = std::env::temp_dir()
            .join(format!("stb-web-no-such-dir-{}", std::process::id()))
            .join("w.csv");

        let result = waitlist_export(&db, &file);

        assert!(
            matches!(&result, Err(AdminError::Io { path, .. }) if path == &file),
            "got {result:?}"
        );
    }
}
