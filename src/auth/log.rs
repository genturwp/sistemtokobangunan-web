//! The back office's append-only log (`admin_log`, migration 0003; RFC-0008 §2, ADR-0124 §7):
//! who did what to which subject, and the values before and after as JSON. SQLite triggers
//! refuse `UPDATE` and `DELETE` on it.
//!
//! Callers never put a password, a TOTP secret or code, a token, or a lead's contact data or
//! notes into a row (ruling W9).

use rusqlite::{Connection, params};

/// Appends one row. `at` is a stored time ([`super::stored_time`]); `user_id` is the signed-in
/// account, `None` for a failed sign-in or a command run on the server.
pub fn write(
    conn: &Connection,
    at: &str,
    user_id: Option<i64>,
    action: &str,
    subject: &str,
    before: Option<&serde_json::Value>,
    after: Option<&serde_json::Value>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO admin_log (at, user_id, action, subject, before_json, after_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            at,
            user_id,
            action,
            subject,
            before.map(serde_json::Value::to_string),
            after.map(serde_json::Value::to_string)
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use serde_json::json;

    #[test]
    fn write_appends_a_row_with_json() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        write(
            &conn,
            "2026-12-09T03:04:05Z",
            None,
            "masuk_gagal",
            "owner",
            None,
            Some(&json!({"ip": "203.0.113.9"})),
        )
        .unwrap();
        let row: (
            String,
            Option<i64>,
            String,
            String,
            Option<String>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT at, user_id, action, subject, before_json, after_json FROM admin_log",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            row,
            (
                "2026-12-09T03:04:05Z".into(),
                None,
                "masuk_gagal".into(),
                "owner".into(),
                None,
                Some(r#"{"ip":"203.0.113.9"}"#.into())
            )
        );
    }

    #[test]
    fn admin_log_refuses_update_and_delete() {
        let db = Db::open_in_memory().unwrap();
        let conn = db.lock_blocking();
        write(&conn, "2026-12-09T03:04:05Z", None, "a", "s", None, None).unwrap();
        for sql in ["UPDATE admin_log SET action = 'b'", "DELETE FROM admin_log"] {
            let error = conn.execute(sql, []).unwrap_err().to_string();
            assert!(error.contains("admin_log is append-only"), "{sql}: {error}");
        }
        let rows: i64 = conn
            .query_row(
                "SELECT count(*) FROM admin_log WHERE action = 'a'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 1);
    }
}
