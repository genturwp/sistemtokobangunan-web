//! The back-office account commands (ADR-0124 §1; website plan 2 Task 1): `admin-create`,
//! `admin-reset-password` and `admin-reset-totp`, driven through a scripted [`Prompt`] against a
//! temporary database, and the real `stb-web` process with piped answers.

use std::collections::VecDeque;
use std::io::{self, Write as _};
use std::process::{Command, Output, Stdio};

use rusqlite::Connection;
use stb_web::admin_cli::{self, AdminError, Prompt};
use stb_web::auth::{account, base32, password, totp};
use stb_web::db::Db;
use time::OffsetDateTime;
use time::macros::datetime;

/// When the tests run the commands: the start of a TOTP step, so the prompts cannot carry the
/// check into a later step.
const NOW: OffsetDateTime = datetime!(2026-12-09 03:00:00 UTC);

const SECRET: [u8; 20] = [7; 20];
const NEW_SECRET: [u8; 20] = [8; 20];
const PASSWORD: &str = "kata-sandi-rahasia-1";
const NEW_PASSWORD: &str = "kata-sandi-rahasia-2";

/// Answers the prompts in order; a prompt past the end is an `UnexpectedEof`.
#[derive(Default)]
struct Script {
    answers: VecDeque<String>,
    asked: Vec<String>,
}

impl Script {
    fn new(answers: &[&str]) -> Script {
        Script {
            answers: answers.iter().map(|answer| (*answer).to_owned()).collect(),
            asked: Vec::new(),
        }
    }

    fn answer(&mut self, label: &str) -> io::Result<String> {
        self.asked.push(label.to_owned());
        self.answers
            .pop_front()
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))
    }
}

impl Prompt for Script {
    fn secret(&mut self, label: &str) -> io::Result<String> {
        self.answer(label)
    }

    fn line(&mut self, label: &str) -> io::Result<String> {
        self.answer(label)
    }
}

/// The code an authenticator app shows for `secret` `steps` steps after [`NOW`].
fn code(secret: &[u8], steps: i64) -> String {
    format!(
        "{:06}",
        totp::code_at(secret, totp::step_of(NOW.unix_timestamp()) + steps)
    )
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn log_actions(conn: &Connection) -> Vec<(String, String)> {
    let mut stmt = conn
        .prepare("SELECT action, subject FROM admin_log ORDER BY id")
        .unwrap();
    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn assert_no_password(out: &[u8]) {
    let out = String::from_utf8_lossy(out);
    for secret in [PASSWORD, NEW_PASSWORD] {
        assert!(!out.contains(secret), "out shows the password: {out}");
    }
}

/// Makes `owner` with [`PASSWORD`] and [`SECRET`].
fn create_owner(db: &Db) {
    let mut script = Script::new(&[PASSWORD, PASSWORD, &code(&SECRET, 0)]);
    admin_cli::admin_create(db, "owner", SECRET, &mut script, &mut Vec::new(), NOW).unwrap();
}

#[test]
fn admin_create_saves_after_a_right_code() {
    let db = Db::open_in_memory().unwrap();
    let mut script = Script::new(&[PASSWORD, PASSWORD, &code(&SECRET, 0)]);
    let mut out = Vec::new();

    admin_cli::admin_create(&db, "owner", SECRET, &mut script, &mut out, NOW).unwrap();

    let text = String::from_utf8(out.clone()).unwrap();
    let b32 = base32::encode(&SECRET);
    assert!(text.contains(&b32), "{text}");
    assert!(text.contains(&totp::otpauth_uri("owner", &b32)), "{text}");
    assert_no_password(&out);
    assert_eq!(script.asked.len(), 3);

    let conn = db.lock_blocking();
    let user = account::by_name(&conn, "owner").unwrap().unwrap();
    assert_eq!(user.totp_secret, SECRET.to_vec());
    assert_eq!(
        user.last_totp_step,
        Some(totp::step_of(NOW.unix_timestamp()))
    );
    assert!(!user.disabled);
    assert!(password::verify(&user.password_phc, PASSWORD));
    assert_eq!(
        log_actions(&conn),
        [("akun_buat".to_owned(), "owner".to_owned())]
    );
    let after: String = conn
        .query_row("SELECT after_json FROM admin_log", [], |row| row.get(0))
        .unwrap();
    assert!(
        !after.contains(PASSWORD) && !after.contains("argon2"),
        "{after}"
    );
}

#[test]
fn admin_create_accepts_the_code_of_the_next_step() {
    let db = Db::open_in_memory().unwrap();
    let mut script = Script::new(&[PASSWORD, PASSWORD, &code(&SECRET, 1)]);
    admin_cli::admin_create(&db, "owner", SECRET, &mut script, &mut Vec::new(), NOW).unwrap();
    let user = account::by_name(&db.lock_blocking(), "owner")
        .unwrap()
        .unwrap();
    assert_eq!(
        user.last_totp_step,
        Some(totp::step_of(NOW.unix_timestamp()) + 1)
    );
}

#[test]
fn admin_create_refuses_a_wrong_code_and_saves_nothing() {
    let db = Db::open_in_memory().unwrap();
    for wrong in [code(&SECRET, -2), code(&NEW_SECRET, 0), "abcdef".to_owned()] {
        let mut script = Script::new(&[PASSWORD, PASSWORD, &wrong]);
        let mut out = Vec::new();
        let result = admin_cli::admin_create(&db, "owner", SECRET, &mut script, &mut out, NOW);
        assert!(matches!(result, Err(AdminError::WrongCode)), "{result:?}");
        assert_no_password(&out);
    }
    let conn = db.lock_blocking();
    assert_eq!(count(&conn, "SELECT count(*) FROM admin_user"), 0);
    assert_eq!(count(&conn, "SELECT count(*) FROM admin_log"), 0);
}

#[test]
fn admin_create_refuses_short_or_mismatched_passwords() {
    let db = Db::open_in_memory().unwrap();
    let eleven = "a".repeat(11);
    let eleven_accented = "é".repeat(11);
    // (answers, refused as a mismatch rather than as too short)
    let cases: [(&[&str], bool); 3] = [
        (&[&eleven], false),
        // Eleven characters but 22 bytes: the rule counts characters.
        (&[&eleven_accented], false),
        (&[PASSWORD, NEW_PASSWORD], true),
    ];
    for (answers, mismatch) in cases {
        let mut script = Script::new(answers);
        let mut out = Vec::new();
        let error =
            admin_cli::admin_create(&db, "owner", SECRET, &mut script, &mut out, NOW).unwrap_err();
        if mismatch {
            assert!(
                matches!(error, AdminError::PasswordMismatch),
                "{answers:?}: {error:?}"
            );
        } else {
            assert!(
                matches!(error, AdminError::PasswordTooShort),
                "{answers:?}: {error:?}"
            );
        }
        // Refused before the secret is shown.
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    }
    let conn = db.lock_blocking();
    assert_eq!(count(&conn, "SELECT count(*) FROM admin_user"), 0);
    assert_eq!(count(&conn, "SELECT count(*) FROM admin_log"), 0);
}

#[test]
fn admin_create_refuses_a_taken_or_bad_username() {
    let db = Db::open_in_memory().unwrap();
    create_owner(&db);

    let mut script = Script::new(&[PASSWORD, PASSWORD, &code(&NEW_SECRET, 0)]);
    let result =
        admin_cli::admin_create(&db, "owner", NEW_SECRET, &mut script, &mut Vec::new(), NOW);
    assert!(
        matches!(&result, Err(AdminError::UsernameTaken(name)) if name == "owner"),
        "{result:?}"
    );
    assert!(script.asked.is_empty(), "asked {:?}", script.asked);

    let long = "a".repeat(33);
    for bad in ["ab", long.as_str(), "Owner", "own er", "pemilik/toko", ""] {
        let mut script = Script::new(&[PASSWORD, PASSWORD, &code(&NEW_SECRET, 0)]);
        let result =
            admin_cli::admin_create(&db, bad, NEW_SECRET, &mut script, &mut Vec::new(), NOW);
        assert!(
            matches!(result, Err(AdminError::Username)),
            "{bad:?}: {result:?}"
        );
        assert!(script.asked.is_empty(), "{bad:?}");
    }
    let conn = db.lock_blocking();
    assert_eq!(count(&conn, "SELECT count(*) FROM admin_user"), 1);
    assert_eq!(
        account::by_name(&conn, "owner")
            .unwrap()
            .unwrap()
            .totp_secret,
        SECRET.to_vec()
    );
}

#[test]
fn reset_password_and_reset_totp_end_sessions() {
    let db = Db::open_in_memory().unwrap();
    create_owner(&db);
    let session = |db: &Db, token: &str| {
        let conn = db.lock_blocking();
        let id = account::by_name(&conn, "owner").unwrap().unwrap().id;
        conn.execute(
            "INSERT INTO admin_session (token_sha256, user_id, csrf, created_at, expires_at)
             VALUES (?1, ?2, 'c', '2026-12-09T03:00:00Z', '2026-12-09T11:00:00Z')",
            rusqlite::params![token, id],
        )
        .unwrap();
    };
    let sessions = |db: &Db| count(&db.lock_blocking(), "SELECT count(*) FROM admin_session");

    session(&db, "one");
    let mut script = Script::new(&[NEW_PASSWORD, NEW_PASSWORD]);
    admin_cli::admin_reset_password(&db, "owner", &mut script, NOW).unwrap();
    assert_eq!(sessions(&db), 0);
    {
        let conn = db.lock_blocking();
        let user = account::by_name(&conn, "owner").unwrap().unwrap();
        assert!(password::verify(&user.password_phc, NEW_PASSWORD));
        assert!(!password::verify(&user.password_phc, PASSWORD));
    }

    session(&db, "two");
    let mut script = Script::new(&[&code(&NEW_SECRET, 0)]);
    let mut out = Vec::new();
    admin_cli::admin_reset_totp(&db, "owner", NEW_SECRET, &mut script, &mut out, NOW).unwrap();
    assert_eq!(sessions(&db), 0);
    let text = String::from_utf8(out.clone()).unwrap();
    assert!(text.contains(&totp::otpauth_uri("owner", &base32::encode(&NEW_SECRET))));
    assert_no_password(&out);

    let conn = db.lock_blocking();
    let user = account::by_name(&conn, "owner").unwrap().unwrap();
    assert_eq!(user.totp_secret, NEW_SECRET.to_vec());
    assert_eq!(
        user.last_totp_step,
        Some(totp::step_of(NOW.unix_timestamp()))
    );
    let actions: Vec<String> = log_actions(&conn).into_iter().map(|(a, _)| a).collect();
    assert_eq!(
        actions,
        ["akun_buat", "akun_reset_sandi", "akun_reset_totp"]
    );
}

#[test]
fn a_reset_totp_with_a_wrong_code_changes_nothing() {
    let db = Db::open_in_memory().unwrap();
    create_owner(&db);
    let mut script = Script::new(&[&code(&SECRET, 0)]);
    let result =
        admin_cli::admin_reset_totp(&db, "owner", NEW_SECRET, &mut script, &mut Vec::new(), NOW);
    assert!(matches!(result, Err(AdminError::WrongCode)), "{result:?}");
    let conn = db.lock_blocking();
    let user = account::by_name(&conn, "owner").unwrap().unwrap();
    assert_eq!(user.totp_secret, SECRET.to_vec());
    assert_eq!(log_actions(&conn).len(), 1);
}

#[test]
fn resets_refuse_an_unknown_account_before_asking() {
    let db = Db::open_in_memory().unwrap();
    let mut script = Script::new(&[NEW_PASSWORD, NEW_PASSWORD]);
    let result = admin_cli::admin_reset_password(&db, "nobody", &mut script, NOW);
    assert!(
        matches!(&result, Err(AdminError::UnknownUser(name)) if name == "nobody"),
        "{result:?}"
    );
    let result =
        admin_cli::admin_reset_totp(&db, "nobody", NEW_SECRET, &mut script, &mut Vec::new(), NOW);
    assert!(
        matches!(result, Err(AdminError::UnknownUser(_))),
        "{result:?}"
    );
    assert!(script.asked.is_empty());
}

// ---- The real process ---------------------------------------------------------------------------

/// Runs `stb-web` with only `STB_DATABASE_PATH` set, `stdin` piped in.
fn run(database: &std::path::Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_stb-web"))
        .args(args)
        .env_remove("STB_BASE_URL")
        .env_remove("STB_WHATSAPP_NUMBER")
        .env_remove("STB_CONTACT_EMAIL")
        .env("STB_DATABASE_PATH", database)
        .env("RUST_LOG", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run stb-web");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn the_admin_commands_check_their_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("web.db");
    Db::open(&database).unwrap();
    for args in [
        &["admin-create"][..],
        &["admin-create", "a", "b"],
        &["admin-reset-password"],
        &["admin-reset-totp"],
        &["admin-unknown", "owner"],
    ] {
        let output = run(&database, args, "");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("admin-create <username>"),
            "{args:?}"
        );
    }
}

#[test]
fn admin_create_reads_piped_answers_and_refuses_a_wrong_code() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("web.db");
    Db::open(&database).unwrap();

    let output = run(
        &database,
        &["admin-create", "owner"],
        &format!("{PASSWORD}\n{PASSWORD}\nabcdef\n"),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("otpauth://totp/SistemTokoBangunan:owner?secret="),
        "{stdout}"
    );
    assert!(stderr.contains("the code is wrong"), "{stderr}");
    assert!(!stdout.contains(PASSWORD) && !stderr.contains(PASSWORD));
    let conn = Connection::open(&database).unwrap();
    assert_eq!(count(&conn, "SELECT count(*) FROM admin_user"), 0);

    let output = run(&database, &["admin-reset-password", "nobody"], "");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("no account nobody"));
}
