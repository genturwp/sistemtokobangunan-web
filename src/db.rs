//! The SQLite database: one connection behind a mutex, used from blocking threads (ADR-0009).

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rusqlite::{Connection, TransactionBehavior};

/// Why a database operation failed.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error("database schema version {found} is newer than this binary knows ({known})")]
    UnknownVersion { found: i64, known: i64 },
}

/// Shared handle to the database.
#[derive(Clone, Debug)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

/// Schema migrations, in order: (version, SQL). Version `n` is applied when
/// `PRAGMA user_version` is below `n`. Append only; never edit a released migration.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_lead.sql")),
    (2, include_str!("../migrations/0002_licence.sql")),
    (3, include_str!("../migrations/0003_back_office.sql")),
];

/// How long a statement waits for a lock held by another connection.
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

impl Db {
    /// Opens (or creates) the database file and applies pending migrations.
    pub fn open(path: &Path) -> Result<Db, DbError> {
        Db::init(Connection::open(path)?)
    }

    /// Opens a private in-memory database with all migrations applied (tests).
    pub fn open_in_memory() -> Result<Db, DbError> {
        Db::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Db, DbError> {
        // `journal_mode` answers with the mode in force ("memory" for an in-memory database).
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        // Overwrite deleted content with zeros, so a deleted lead's bytes do not stay in free
        // pages, which the online backup copies (the /privasi promise, ADR-0126 §5).
        conn.pragma_update(None, "secure_delete", true)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        migrate(&mut conn)?;
        Ok(Db {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Runs `f` with the connection on a blocking thread.
    pub async fn call<F, T>(&self, f: F) -> Result<T, DbError>
    where
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        let result = tokio::task::spawn_blocking(move || f(&mut lock(&conn))).await?;
        Ok(result?)
    }

    /// Locks the connection on the calling thread, for synchronous callers such as the owner's
    /// CLI subcommands. Async code uses [`Db::call`] instead: never hold the guard across an
    /// `.await`, and never call this on a runtime worker thread.
    pub fn lock_blocking(&self) -> MutexGuard<'_, Connection> {
        lock(&self.conn)
    }
}

/// Locks the connection, ignoring poisoning: a panic in an earlier holder poisons the mutex, but
/// the connection itself is still usable (a `rusqlite::Transaction` rolls back when dropped
/// during unwinding).
fn lock(conn: &Mutex<Connection>) -> MutexGuard<'_, Connection> {
    conn.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Applies every migration newer than `PRAGMA user_version`, and sets the new version, in one
/// transaction: either all of them land or none.
fn migrate(conn: &mut Connection) -> Result<(), DbError> {
    let known = MIGRATIONS.last().map_or(0, |(version, _)| *version);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if found > known {
        return Err(DbError::UnknownVersion { found, known });
    }
    for (version, sql) in MIGRATIONS {
        if *version > found {
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", version)?;
            tracing::info!(version, "applied database migration");
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDbFile;

    #[tokio::test]
    async fn migrations_set_user_version_3() {
        let db = Db::open_in_memory().unwrap();
        let version: i64 = db
            .call(|conn| conn.query_row("PRAGMA user_version", [], |row| row.get(0)))
            .await
            .unwrap();
        assert_eq!(version, 3);
        let tables: i64 = db
            .call(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'lead'",
                    [],
                    |row| row.get(0),
                )
            })
            .await
            .unwrap();
        assert_eq!(tables, 1);
    }

    #[tokio::test]
    async fn open_file_sets_pragmas() {
        let file = TempDbFile::new("pragmas");
        let path = file.0.clone();
        let db = Db::open(&path).unwrap();
        let (journal_mode, foreign_keys, busy_timeout, secure_delete) = db
            .call(|conn| {
                let journal_mode: String =
                    conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
                let foreign_keys: i64 =
                    conn.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
                let busy_timeout: i64 =
                    conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
                let secure_delete: i64 =
                    conn.query_row("PRAGMA secure_delete", [], |row| row.get(0))?;
                Ok((journal_mode, foreign_keys, busy_timeout, secure_delete))
            })
            .await
            .unwrap();

        assert_eq!(journal_mode, "wal");
        assert_eq!(foreign_keys, 1);
        assert_eq!(busy_timeout, 5000);
        // Deleted leads leave no bytes in free pages, which the online backup would copy.
        assert_eq!(secure_delete, 1);
    }

    #[tokio::test]
    async fn reopening_keeps_data_and_version() {
        let file = TempDbFile::new("reopen");
        let path = file.0.clone();
        {
            let db = Db::open(&path).unwrap();
            db.call(|conn| {
                conn.execute(
                    "INSERT INTO lead (kind, name, whatsapp, store_name, consent_at, created_at) \
                     VALUES ('waitlist', 'n', '+6281234567890', 's', 't', 't')",
                    [],
                )
            })
            .await
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        let (version, rows): (i64, i64) = db
            .call(|conn| {
                let version = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
                let rows = conn.query_row("SELECT count(*) FROM lead", [], |row| row.get(0))?;
                Ok((version, rows))
            })
            .await
            .unwrap();

        assert_eq!(version, 3);
        assert_eq!(rows, 1);
    }

    #[test]
    fn lock_blocking_gives_the_migrated_connection_without_a_runtime() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 3);
    }

    #[test]
    fn newer_schema_than_binary_is_refused() {
        let file = TempDbFile::new("newer");
        let path = file.0.clone();
        {
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "user_version", 99).unwrap();
        }
        let result = Db::open(&path);

        assert!(
            matches!(
                result,
                Err(DbError::UnknownVersion {
                    found: 99,
                    known: 3
                })
            ),
            "got {result:?}"
        );
    }

    /// A connection at schema version 2 (migrations 0001–0002 only), as a server deployed
    /// before migration 0003 has it.
    fn version_2() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        for (version, sql) in &MIGRATIONS[..2] {
            conn.execute_batch(sql).unwrap();
            conn.pragma_update(None, "user_version", version).unwrap();
        }
        conn
    }

    #[test]
    fn migration_3_backfills_last_signup_and_seeds_templates() {
        let conn = version_2();
        conn.execute(
            "INSERT INTO lead (kind, name, whatsapp, store_name, consent_at, created_at) \
             VALUES ('waitlist', 'n', '+6281234567890', 's', '2026-11-09T01:00:00Z', \
             '2026-11-09T01:00:00Z')",
            [],
        )
        .unwrap();
        let db = Db::init(conn).unwrap();
        let conn = db.lock_blocking();

        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 3);
        let lead: (String, Option<String>, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT notes, last_signup_at, last_download_at, updated_at FROM lead",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            lead,
            (
                String::new(),
                Some("2026-11-09T01:00:00Z".into()),
                None,
                None
            )
        );

        let mut stmt = conn
            .prepare("SELECT stage, text, updated_at FROM message_template ORDER BY stage")
            .unwrap();
        let templates: Vec<(String, String, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let stages: Vec<&str> = templates
            .iter()
            .map(|(stage, _, _)| stage.as_str())
            .collect();
        assert_eq!(
            stages,
            [
                "hari_1", "hari_12", "hari_14", "hari_3", "hari_7", "setelah", "waitlist"
            ]
        );
        for (stage, text, updated_at) in &templates {
            assert_eq!(updated_at, "2026-12-09T00:00:00Z", "{stage}");
            assert!(text.starts_with("Halo {nama}, "), "{stage}: {text}");
            assert!(text.chars().count() <= 1000, "{stage}");
            // Only the three placeholders the admin may use (ruling: 'Hanya {nama}, {toko} dan
            // {sisa_hari} yang bisa dipakai.').
            let rest = text
                .replace("{nama}", "")
                .replace("{toko}", "")
                .replace("{sisa_hari}", "");
            assert!(
                !rest.contains('{') && !rest.contains('}'),
                "{stage}: {text}"
            );
        }
        let texts: Vec<(&str, &str)> = templates
            .iter()
            .map(|(stage, text, _)| (stage.as_str(), text.as_str()))
            .collect();
        assert_eq!(
            texts,
            [
                (
                    "hari_1",
                    "Halo {nama}, terima kasih sudah mencoba SistemTokoBangunan untuk {toko}. \
                     Kalau ada kendala saat memasang aplikasinya, balas pesan ini saja ya."
                ),
                (
                    "hari_12",
                    "Halo {nama}, masa coba SistemTokoBangunan di {toko} tinggal {sisa_hari} \
                     hari. Kalau ingin lanjut memakai, kami bantu pilih paket yang cocok."
                ),
                (
                    "hari_14",
                    "Halo {nama}, hari ini hari terakhir masa coba SistemTokoBangunan di {toko}. \
                     Mau kami bantu pilih paket yang cocok?"
                ),
                (
                    "hari_3",
                    "Halo {nama}, bagaimana SistemTokoBangunan di {toko} sejauh ini? Sudah \
                     sempat mencatat kasbon pelanggan? Kalau perlu dibantu, kami siap."
                ),
                (
                    "hari_7",
                    "Halo {nama}, masa coba SistemTokoBangunan di {toko} tinggal {sisa_hari} \
                     hari. Ada yang ingin ditanyakan atau mau kami bantu atur?"
                ),
                (
                    "setelah",
                    "Halo {nama}, masa coba SistemTokoBangunan di {toko} sudah selesai. Kalau \
                     ingin melanjutkan, balas pesan ini dan kami bantu."
                ),
                (
                    "waitlist",
                    "Halo {nama}, terima kasih sudah mendaftar untuk dikabari tentang \
                     SistemTokoBangunan. Aplikasinya sekarang sudah bisa dicoba gratis 14 hari."
                ),
            ]
        );
    }

    #[test]
    fn migration_3_creates_the_back_office_tables_on_a_new_database() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        for table in [
            "admin_user",
            "admin_session",
            "admin_log",
            "release",
            "download_token",
            "message_template",
        ] {
            let found: i64 = conn
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(found, 1, "{table}");
        }
        let templates: i64 = conn
            .query_row("SELECT count(*) FROM message_template", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(templates, 7);
    }

    /// Inserts a release; `Err` carries SQLite's message.
    fn release(
        conn: &Connection,
        version: &str,
        state: &str,
        code: Option<&str>,
    ) -> Result<(), String> {
        conn.execute(
            "INSERT INTO release (version, size_bytes, sha256, state, pilot_code_sha256, \
             uploaded_at, state_changed_at) VALUES (?1, 1, 'h', ?2, ?3, 't', 't')",
            rusqlite::params![version, state, code],
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
    }

    #[test]
    fn release_allows_one_pilot_and_one_publik() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        release(&conn, "1.0.0", "pilot", Some("c1")).unwrap();
        release(&conn, "1.0.1", "pilot", Some("c2")).unwrap_err();
        release(&conn, "1.0.2", "pilot", None).unwrap_err();
        release(&conn, "1.0.3", "draf", Some("c3")).unwrap_err();
        release(&conn, "1.0.4", "publik", None).unwrap();
        release(&conn, "1.0.5", "publik", None).unwrap_err();
        release(&conn, "1.0.6", "draf", None).unwrap();
        release(&conn, "1.0.7", "draf", None).unwrap();
        release(&conn, "1.0.7", "draf", None).unwrap_err();
        release(&conn, "1.0.8", "beta", None).unwrap_err();
    }

    #[test]
    fn deleting_a_lead_removes_its_download_tokens() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        conn.execute(
            "INSERT INTO lead (kind, name, whatsapp, store_name, consent_at, created_at) \
             VALUES ('trial', 'n', '+6281234567890', 's', 't', 't')",
            [],
        )
        .unwrap();
        let lead = conn.last_insert_rowid();
        release(&conn, "1.0.0", "draf", None).unwrap();
        let release_id = conn.last_insert_rowid();
        for token in ["a", "b"] {
            conn.execute(
                "INSERT INTO download_token (token_sha256, lead_id, release_id, created_at) \
                 VALUES (?1, ?2, ?3, 't')",
                rusqlite::params![token, lead, release_id],
            )
            .unwrap();
        }
        let tokens = |conn: &Connection| -> i64 {
            conn.query_row("SELECT count(*) FROM download_token", [], |row| row.get(0))
                .unwrap()
        };
        conn.execute("DELETE FROM lead WHERE id = ?1", [lead])
            .unwrap();
        assert_eq!(tokens(&conn), 0);
    }
}
