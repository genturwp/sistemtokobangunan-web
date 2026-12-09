//! *Rilis* (upload, Draf/Pilot/Publik, Tarik, Hapus) and the one-time download `/unduh/<token>`
//! (RFC-0008 §3, ADR-0125; plan 2 Task 3).

mod common;

use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use sha2::{Digest, Sha256};
use stb_web::db::Db;
use stb_web::release::{self, MAX_BYTES};
use stb_web::signer::Clock;
use stb_web::web::router;
use tempfile::TempDir;
use time::Duration;

const CLIENT: &str = "203.0.113.7";
const VERSION: &str = "1.0.0-beta.1";
const BOUNDARY: &str = "stbTestBoundary7f3a";
const TOO_LARGE: &str = "File lebih dari 25 MB.";
const NOT_EXE: &str = "File bukan program Windows (.exe).";
const GONE: &str = "Tautan unduhan ini sudah dipakai atau sudah tidak berlaku.";
const PILOT_NOTE: &str = "Simpan alamat ini. Alamat hanya ditampilkan sekali.";
const NO_RELOAD: &str = "Jangan muat ulang halaman ini.";
const PILOT_PREFIX: &str = "https://example.test/coba-gratis/pilot/";

struct Fixture {
    db: Db,
    clock: Arc<TestClock>,
    dir: TempDir,
    app: Router,
    cookie: String,
    csrf: String,
}

async fn fixture() -> Fixture {
    let db = db_with_owner();
    let clock = TestClock::new();
    let dir = tempfile::tempdir().unwrap();
    let app = router(test_state(db.clone(), dir.path(), clock.clone()));
    let (cookie, csrf) = sign_in(&app, &clock, CLIENT).await;
    Fixture {
        db,
        clock,
        dir,
        app,
        cookie,
        csrf,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `len` bytes starting with `MZ`, then a pattern that is not all zeros.
fn installer(len: usize) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    bytes[..2].copy_from_slice(b"MZ");
    bytes
}

enum Part<'a> {
    Text(&'a str, &'a str),
    File(&'a [u8]),
}

/// A `multipart/form-data` body with `parts` in order; the file part is named `file`.
fn multipart(parts: &[Part<'_>]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        match part {
            Part::Text(name, value) => {
                body.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
                        .as_bytes(),
                );
            }
            Part::File(bytes) => {
                body.extend_from_slice(
                    b"Content-Disposition: form-data; name=\"file\"; filename=\"../../setup.exe\"\r\n\
                      Content-Type: application/octet-stream\r\n\r\n",
                );
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

fn upload_request(body: Vec<u8>, cookie: Option<&str>) -> Request<Body> {
    let mut request = Request::post("/admin/rilis").header(
        header::CONTENT_TYPE,
        format!("multipart/form-data; boundary={BOUNDARY}"),
    );
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, format!("stb_admin={cookie}"));
    }
    request.body(Body::from(body)).unwrap()
}

async fn upload(f: &Fixture, version: &str, notes: &str, file: &[u8]) -> Answer {
    let body = multipart(&[
        Part::Text("csrf", &f.csrf),
        Part::Text("version", version),
        Part::Text("notes", notes),
        Part::File(file),
    ]);
    send(&f.app, upload_request(body, Some(&f.cookie))).await
}

/// `POST /admin/rilis/<id>/<action>` with the session's CSRF token.
async fn act(f: &Fixture, id: i64, action: &str) -> Answer {
    send(
        &f.app,
        post(
            &format!("/admin/rilis/{id}/{action}"),
            &format!("csrf={}", f.csrf),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await
}

/// The names in the releases directory, sorted.
fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[derive(Debug, PartialEq, Eq)]
struct Row {
    id: i64,
    version: String,
    notes: String,
    size: i64,
    sha256: String,
    state: String,
    pilot_sha: Option<String>,
    downloads: i64,
}

fn rows(db: &Db) -> Vec<Row> {
    let conn = db.lock_blocking();
    let mut stmt = conn
        .prepare(
            "SELECT id, version, notes, size_bytes, sha256, state, pilot_code_sha256, downloads
             FROM release ORDER BY id",
        )
        .unwrap();
    stmt.query_map([], |row| {
        Ok(Row {
            id: row.get(0)?,
            version: row.get(1)?,
            notes: row.get(2)?,
            size: row.get(3)?,
            sha256: row.get(4)?,
            state: row.get(5)?,
            pilot_sha: row.get(6)?,
            downloads: row.get(7)?,
        })
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn states(db: &Db) -> Vec<(i64, String)> {
    rows(db)
        .into_iter()
        .map(|row| (row.id, row.state))
        .collect()
}

/// The admin log as (action, subject, before_json, after_json), oldest first, without the
/// sign-in.
fn log(db: &Db) -> Vec<(String, String, Option<String>, Option<String>)> {
    let conn = db.lock_blocking();
    let mut stmt = conn
        .prepare(
            "SELECT action, subject, before_json, after_json FROM admin_log
             WHERE action LIKE 'rilis_%' ORDER BY id",
        )
        .unwrap();
    stmt.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn actions(db: &Db) -> Vec<String> {
    log(db).into_iter().map(|row| row.0).collect()
}

/// The pilot code in an answer's address, if any.
fn pilot_code(body: &str) -> Option<String> {
    let start = body.find(PILOT_PREFIX)? + PILOT_PREFIX.len();
    let code = &body[start..start + 32];
    assert!(
        code.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{code}"
    );
    Some(code.to_owned())
}

fn insert_lead(db: &Db) -> i64 {
    let conn = db.lock_blocking();
    conn.execute(
        "INSERT INTO lead (kind, name, whatsapp, store_name, consent_at, created_at)
         VALUES ('trial', 'Budi', '+6281234567890', 'TB Maju', ?1, ?1)",
        ["2026-12-09T02:00:00Z"],
    )
    .unwrap();
    conn.last_insert_rowid()
}

fn issue(f: &Fixture, lead: i64, release_id: i64) -> String {
    release::issue_token(&f.db.lock_blocking(), lead, release_id, f.clock.now_utc()).unwrap()
}

fn token_used_at(db: &Db) -> Vec<Option<String>> {
    let conn = db.lock_blocking();
    let mut stmt = conn
        .prepare("SELECT used_at FROM download_token ORDER BY id")
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn last_download_at(db: &Db, lead: i64) -> Option<String> {
    db.lock_blocking()
        .query_row(
            "SELECT last_download_at FROM lead WHERE id = ?1",
            [lead],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn upload_streams_to_a_fixed_name() {
    let f = fixture().await;
    let bytes = installer(1024 * 1024);
    let answer = upload(&f, VERSION, "Perbaikan <b>kasbon</b>", &bytes).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    assert_eq!(answer.location(), Some("/admin/rilis?selesai=unggah"));

    assert_eq!(files(f.dir.path()), ["release-1.exe"]);
    assert_eq!(
        std::fs::read(f.dir.path().join("release-1.exe")).unwrap(),
        bytes
    );
    assert_eq!(
        rows(&f.db),
        [Row {
            id: 1,
            version: VERSION.into(),
            notes: "Perbaikan <b>kasbon</b>".into(),
            size: 1024 * 1024,
            sha256: sha256_hex(&bytes),
            state: "draf".into(),
            pilot_sha: None,
            downloads: 0,
        }]
    );
    assert_eq!(actions(&f.db), ["rilis_unggah"]);
    assert_eq!(log(&f.db)[0].1, format!("release #1 {VERSION}"));

    let page = send(&f.app, get("/admin/rilis?selesai=unggah", Some(&f.cookie))).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert!(page.body.contains(VERSION), "{}", page.body);
    assert!(page.body.contains("Draf"));
    assert!(!page.body.contains("<b>kasbon</b>"), "notes are escaped");
    assert!(page.body.contains("Installer diunggah sebagai Draf."));
    assert!(
        page.body
            .contains("Unggah hanya installer yang sudah ditandatangani (code signing).")
    );
}

#[tokio::test]
async fn oversize_or_non_exe_upload_leaves_nothing() {
    let f = fixture().await;
    let too_big = installer(MAX_BYTES as usize + 1);
    let answer = upload(&f, VERSION, "", &too_big).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(answer.body.contains(TOO_LARGE), "{}", answer.body);
    assert!(
        answer.body.contains(&format!(r#"value="{VERSION}""#)),
        "the form keeps the version"
    );
    assert!(files(f.dir.path()).is_empty());
    assert!(rows(&f.db).is_empty());

    // Past the route's body limit (here: an exactly 25 MiB file after 128 KiB of an ignored
    // field) the stream itself fails; the same answer, nothing kept.
    let padding = "a".repeat(128 * 1024);
    let at_limit = installer(MAX_BYTES as usize);
    let body = multipart(&[
        Part::Text("csrf", &f.csrf),
        Part::Text("version", VERSION),
        Part::Text("padding", &padding),
        Part::File(&at_limit),
    ]);
    let answer = send(&f.app, upload_request(body, Some(&f.cookie))).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(answer.body.contains(TOO_LARGE), "{}", answer.body);
    assert!(files(f.dir.path()).is_empty());
    assert!(rows(&f.db).is_empty());

    let mut zip = installer(4096);
    zip[..2].copy_from_slice(b"PK");
    let answer = upload(&f, VERSION, "", &zip).await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(answer.body.contains(NOT_EXE), "{}", answer.body);
    assert!(files(f.dir.path()).is_empty());
    assert!(rows(&f.db).is_empty());

    // One byte is not a Windows program; an empty part is no file at all
    // (`an_empty_file_part_is_no_file`).
    let answer = upload(&f, VERSION, "", b"M").await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(answer.body.contains(NOT_EXE));
    assert!(files(f.dir.path()).is_empty());
    assert!(rows(&f.db).is_empty());
    assert!(actions(&f.db).is_empty());

    // Exactly the limit is accepted.
    let answer = upload(&f, VERSION, "", &installer(MAX_BYTES as usize)).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    assert_eq!(files(f.dir.path()), ["release-1.exe"]);
}

#[tokio::test]
async fn bad_or_duplicate_version_is_refused() {
    let f = fixture().await;
    let bytes = installer(2048);
    let too_long = format!("1.0.0-{}", "a".repeat(27));
    assert_eq!(too_long.len(), 33);
    for bad in ["1.0", "1.0.0 beta", "", "v1.0.0", "1.0.0-", &too_long] {
        let answer = upload(&f, bad, "", &bytes).await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(answer.body.contains("Versi harus seperti"), "{bad}");
        assert!(files(f.dir.path()).is_empty(), "{bad}");
    }

    let answer = upload(&f, VERSION, "", &bytes).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    let answer = upload(&f, VERSION, "", &bytes).await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        answer.body.contains("Versi ini sudah ada."),
        "{}",
        answer.body
    );
    assert_eq!(files(f.dir.path()), ["release-1.exe"]);
    assert_eq!(rows(&f.db).len(), 1);

    let long_notes = "x".repeat(2001);
    let answer = upload(&f, "1.0.1", &long_notes, &bytes).await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(answer.body.contains("2.000 karakter"), "{}", answer.body);
    assert_eq!(files(f.dir.path()), ["release-1.exe"]);

    assert!(release::valid_version("1.0.0"));
    assert!(release::valid_version("10.20.30-rc.1"));
    assert!(release::valid_version(&format!("1.0.0-{}", "a".repeat(26))));
}

#[tokio::test]
async fn upload_without_csrf_is_403_and_leaves_no_file() {
    let f = fixture().await;
    let bytes = installer(2048);
    let other = "0".repeat(64);
    let bodies = [
        multipart(&[Part::Text("version", VERSION), Part::File(&bytes)]),
        multipart(&[
            Part::Text("csrf", &other),
            Part::Text("version", VERSION),
            Part::File(&bytes),
        ]),
        // The file before the token: refused before anything is written.
        multipart(&[
            Part::Text("version", VERSION),
            Part::File(&bytes),
            Part::Text("csrf", &f.csrf),
        ]),
    ];
    for body in bodies {
        let answer = send(&f.app, upload_request(body, Some(&f.cookie))).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
    }
    let with_token = multipart(&[
        Part::Text("csrf", &f.csrf),
        Part::Text("version", VERSION),
        Part::File(&bytes),
    ]);
    let answer = send(&f.app, upload_request(with_token, None)).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "no session");
    assert!(files(f.dir.path()).is_empty());
    assert!(rows(&f.db).is_empty());
    assert!(actions(&f.db).is_empty());

    // The state changes need the token too.
    upload(&f, VERSION, "", &bytes).await;
    for action in ["pilot", "publik", "tarik", "hapus"] {
        let answer = send(
            &f.app,
            post(
                &format!("/admin/rilis/1/{action}"),
                &format!("csrf={other}"),
                CLIENT,
                Some(&f.cookie),
            ),
        )
        .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{action}");
    }
    assert_eq!(states(&f.db), [(1, "draf".to_owned())]);
    assert_eq!(files(f.dir.path()), ["release-1.exe"]);
}

#[tokio::test]
async fn pilot_shows_the_address_once() {
    let f = fixture().await;
    upload(&f, VERSION, "", &installer(2048)).await;

    let answer = act(&f, 1, "pilot").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.header("cache-control"), Some("no-store"));
    assert!(answer.body.contains(PILOT_NOTE));
    // A reload re-posts and makes a new address, silently ending the one just sent: the panel
    // says so in a polite live region, next to the note.
    assert!(answer.body.contains(NO_RELOAD), "{}", answer.body);
    let region = answer
        .body
        .find(r#"aria-live="polite""#)
        .expect("a live region");
    let note = answer.body.find(PILOT_NOTE).unwrap();
    let warning = answer.body.find(NO_RELOAD).unwrap();
    assert!(
        region < note && note < warning,
        "the notes are inside the region"
    );
    let code = pilot_code(&answer.body).expect("the pilot address");
    let row = &rows(&f.db)[0];
    assert_eq!(row.state, "pilot");
    assert_eq!(
        row.pilot_sha.as_deref(),
        Some(sha256_hex(code.as_bytes()).as_str())
    );

    let page = send(&f.app, get("/admin/rilis", Some(&f.cookie))).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains(&code));
    assert!(pilot_code(&page.body).is_none());
    assert!(!page.body.contains(NO_RELOAD));
    assert!(page.body.contains("Alamat baru"), "{}", page.body);

    // 'Alamat baru': a new code; the old one finds nothing.
    let answer = act(&f, 1, "pilot").await;
    assert_eq!(answer.status, StatusCode::OK);
    let new_code = pilot_code(&answer.body).unwrap();
    assert_ne!(new_code, code);
    {
        let conn = f.db.lock_blocking();
        assert!(
            release::pilot_by_code(&conn, &sha256_hex(code.as_bytes()))
                .unwrap()
                .is_none()
        );
        let found = release::pilot_by_code(&conn, &sha256_hex(new_code.as_bytes()))
            .unwrap()
            .unwrap();
        assert_eq!(found.id, 1);
        assert_eq!(found.state, release::State::Pilot);
    }

    assert_eq!(
        actions(&f.db),
        ["rilis_unggah", "rilis_pilot", "rilis_pilot"]
    );
    for (_, subject, before, after) in log(&f.db) {
        let text = format!("{subject} {before:?} {after:?}");
        for secret in [&code, &new_code] {
            assert!(!text.contains(secret.as_str()), "{text}");
            assert!(!text.contains(&sha256_hex(secret.as_bytes())), "{text}");
        }
    }

    // A second release made pilot replaces the first, which loses its code.
    upload(&f, "1.0.0", "", &installer(2048)).await;
    let answer = act(&f, 2, "pilot").await;
    assert_eq!(answer.status, StatusCode::OK);
    let rows = rows(&f.db);
    assert_eq!(
        (rows[0].state.as_str(), &rows[0].pilot_sha),
        ("draf", &None)
    );
    assert_eq!(rows[1].state, "pilot");
}

#[tokio::test]
async fn second_publik_replaces_the_first() {
    let f = fixture().await;
    upload(&f, "1.0.0", "", &installer(2048)).await;
    upload(&f, "1.0.1", "", &installer(2048)).await;

    let answer = act(&f, 1, "publik").await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    assert_eq!(answer.location(), Some("/admin/rilis?selesai=publik"));
    assert_eq!(
        release::publik(&f.db.lock_blocking())
            .unwrap()
            .map(|r| r.id),
        Some(1)
    );

    let answer = act(&f, 2, "publik").await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(
        states(&f.db),
        [(1, "draf".to_owned()), (2, "publik".to_owned())]
    );
    assert_eq!(
        release::publik(&f.db.lock_blocking())
            .unwrap()
            .map(|r| r.version),
        Some("1.0.1".to_owned())
    );

    // A pilot made public loses its code in the same step.
    act(&f, 1, "pilot").await;
    act(&f, 1, "publik").await;
    let rows = rows(&f.db);
    assert_eq!(
        (rows[0].state.as_str(), &rows[0].pilot_sha),
        ("publik", &None)
    );
    assert_eq!(rows[1].state, "draf");
    assert_eq!(
        actions(&f.db),
        [
            "rilis_unggah",
            "rilis_unggah",
            "rilis_publik",
            "rilis_publik",
            "rilis_pilot",
            "rilis_publik"
        ]
    );
    let unknown = act(&f, 99, "publik").await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn tarik_and_hapus() {
    let f = fixture().await;
    upload(&f, "1.0.0", "", &installer(2048)).await;
    upload(&f, "1.0.1", "", &installer(2048)).await;

    act(&f, 1, "pilot").await;
    let answer = act(&f, 1, "tarik").await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(answer.location(), Some("/admin/rilis?selesai=tarik"));
    let row = &rows(&f.db)[0];
    assert_eq!((row.state.as_str(), &row.pilot_sha), ("draf", &None));
    // 'Tarik' on a Draf changes nothing.
    assert_eq!(act(&f, 1, "tarik").await.status, StatusCode::CONFLICT);

    let answer = act(&f, 1, "hapus").await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(answer.location(), Some("/admin/rilis?selesai=hapus"));
    assert_eq!(states(&f.db), [(2, "draf".to_owned())]);
    assert_eq!(files(f.dir.path()), ["release-2.exe"]);

    act(&f, 2, "publik").await;
    let answer = act(&f, 2, "hapus").await;
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert!(answer.body.contains("Tarik"), "{}", answer.body);
    assert_eq!(states(&f.db), [(2, "publik".to_owned())]);
    assert_eq!(files(f.dir.path()), ["release-2.exe"]);

    act(&f, 2, "tarik").await;
    assert_eq!(states(&f.db), [(2, "draf".to_owned())]);
    assert_eq!(
        actions(&f.db),
        [
            "rilis_unggah",
            "rilis_unggah",
            "rilis_pilot",
            "rilis_tarik",
            "rilis_hapus",
            "rilis_publik",
            "rilis_tarik"
        ]
    );
    assert_eq!(act(&f, 1, "hapus").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn token_downloads_once() {
    let f = fixture().await;
    let bytes = installer(300 * 1024);
    upload(&f, VERSION, "", &bytes).await;
    act(&f, 1, "publik").await;
    let lead = insert_lead(&f.db);
    let token = issue(&f, lead, 1);
    assert_eq!(token.len(), 64);
    assert!(
        !token_stored_as_is(&f.db, &token),
        "only the token's SHA-256 is stored"
    );

    // A HEAD answers the headers and leaves the token unused.
    let head = send_raw(
        &f.app,
        Request::head(format!("/unduh/{token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
    assert_eq!(
        head.header("content-type"),
        Some("application/vnd.microsoft.portable-executable")
    );
    assert_eq!(token_used_at(&f.db), [None]);
    assert_eq!(rows(&f.db)[0].downloads, 0);

    f.clock.advance(Duration::minutes(5));
    let answer = send_raw(&f.app, get(&format!("/unduh/{token}"), None)).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, bytes);
    assert_eq!(
        answer.header("content-disposition"),
        Some(r#"attachment; filename="SistemTokoBangunan-Setup-1.0.0-beta.1.exe""#)
    );
    assert_eq!(
        answer.header("content-type"),
        Some("application/vnd.microsoft.portable-executable")
    );
    assert_eq!(rows(&f.db)[0].downloads, 1);
    assert_eq!(
        last_download_at(&f.db, lead).as_deref(),
        Some("2026-12-09T03:05:00Z")
    );
    assert_eq!(
        token_used_at(&f.db),
        [Some("2026-12-09T03:05:00Z".to_owned())]
    );

    let again = send(&f.app, get(&format!("/unduh/{token}"), None)).await;
    assert_eq!(again.status, StatusCode::GONE);
    assert!(again.body.contains(GONE), "{}", again.body);
    assert!(
        again.body.contains(r#"href="/coba-gratis""#),
        "a Publik release exists"
    );
    assert!(again.body.contains("https://wa.me/6281234567890"));
    assert_eq!(rows(&f.db)[0].downloads, 1);

    for bad in ["abc", &"g".repeat(64), &"0".repeat(64)] {
        let answer = send(&f.app, get(&format!("/unduh/{bad}"), None)).await;
        assert_eq!(answer.status, StatusCode::GONE, "{bad}");
    }
}

fn token_stored_as_is(db: &Db, token: &str) -> bool {
    db.lock_blocking()
        .query_row(
            "SELECT count(*) FROM download_token WHERE token_sha256 = ?1",
            [token],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
        > 0
}

#[tokio::test]
async fn expired_or_withdrawn_token_is_410() {
    let mut f = fixture().await;
    upload(&f, VERSION, "", &installer(2048)).await;
    let answer = act(&f, 1, "pilot").await;
    assert_eq!(answer.status, StatusCode::OK);
    let lead = insert_lead(&f.db);
    let old = issue(&f, lead, 1);

    {
        let conn = f.db.lock_blocking();
        let almost = f.clock.now_utc() + Duration::hours(24) - Duration::seconds(1);
        let (_, found, found_lead) = release::usable_token(&conn, &old, almost).unwrap().unwrap();
        assert_eq!((found.id, found_lead), (1, lead));
        let expired = f.clock.now_utc() + Duration::hours(24);
        assert!(
            release::usable_token(&conn, &old, expired)
                .unwrap()
                .is_none()
        );
    }
    f.clock.advance(Duration::hours(24));
    let answer = send(&f.app, get(&format!("/unduh/{old}"), None)).await;
    assert_eq!(answer.status, StatusCode::GONE);
    assert!(answer.body.contains(GONE));
    assert!(
        !answer.body.contains(r#"href="/coba-gratis""#),
        "no Publik release: no link to the form"
    );
    assert!(answer.body.contains("https://wa.me/6281234567890"));

    // A fresh token stops working when its release is withdrawn (a new session: the first
    // one ended after 8 hours).
    let (cookie, csrf) = sign_in(&f.app, &f.clock, CLIENT).await;
    (f.cookie, f.csrf) = (cookie, csrf);
    let fresh = issue(&f, lead, 1);
    assert_eq!(act(&f, 1, "tarik").await.status, StatusCode::SEE_OTHER);
    let answer = send(&f.app, get(&format!("/unduh/{fresh}"), None)).await;
    assert_eq!(answer.status, StatusCode::GONE);
    assert_eq!(token_used_at(&f.db), [None, None]);
    assert_eq!(rows(&f.db)[0].downloads, 0);
    assert_eq!(last_download_at(&f.db, lead), None);
}

#[tokio::test]
async fn missing_file_is_404_and_keeps_the_token() {
    let f = fixture().await;
    let bytes = installer(2048);
    upload(&f, VERSION, "", &bytes).await;
    act(&f, 1, "publik").await;
    let lead = insert_lead(&f.db);
    let token = issue(&f, lead, 1);

    let path = f.dir.path().join("release-1.exe");
    let kept = f.dir.path().join("kept.bin");
    std::fs::rename(&path, &kept).unwrap();
    let answer = send(&f.app, get(&format!("/unduh/{token}"), None)).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(token_used_at(&f.db), [None]);
    assert_eq!(rows(&f.db)[0].downloads, 0);
    assert_eq!(last_download_at(&f.db, lead), None);

    std::fs::rename(&kept, &path).unwrap();
    let answer = send_raw(&f.app, get(&format!("/unduh/{token}"), None)).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, bytes);
}

#[tokio::test]
async fn pilot_on_a_publik_release_is_refused() {
    let f = fixture().await;
    upload(&f, VERSION, "", &installer(2048)).await;
    act(&f, 1, "publik").await;
    let before_log = actions(&f.db);

    let answer = act(&f, 1, "pilot").await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert!(pilot_code(&answer.body).is_none());
    assert!(!answer.body.contains(PILOT_NOTE));
    let row = &rows(&f.db)[0];
    assert_eq!((row.state.as_str(), &row.pilot_sha), ("publik", &None));
    assert_eq!(actions(&f.db), before_log, "nothing logged");
    // The home page still offers the trial.
    let home = send(&f.app, get("/", None)).await;
    assert!(home.body.contains("Coba Gratis 14 Hari"), "{}", home.body);
}

#[tokio::test]
async fn fields_after_the_file_are_checked_too() {
    let f = fixture().await;
    let bytes = installer(2048);
    let long_notes = "x".repeat(2001);
    for (late, message) in [
        (
            Part::Text("version", "1.0.0 bukan versi"),
            "Versi harus seperti",
        ),
        (Part::Text("notes", &long_notes), "2.000 karakter"),
    ] {
        let body = multipart(&[
            Part::Text("csrf", &f.csrf),
            Part::Text("version", VERSION),
            Part::Text("notes", ""),
            Part::File(&bytes),
            late,
        ]);
        let answer = send(&f.app, upload_request(body, Some(&f.cookie))).await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY, "{message}");
        assert!(answer.body.contains(message), "{}", answer.body);
        assert!(files(f.dir.path()).is_empty(), "{message}");
        assert!(rows(&f.db).is_empty(), "{message}");
    }
    assert!(actions(&f.db).is_empty());

    // A valid value after the file is the one stored.
    let body = multipart(&[
        Part::Text("csrf", &f.csrf),
        Part::Text("version", VERSION),
        Part::File(&bytes),
        Part::Text("version", "1.0.1"),
        Part::Text("notes", "Perbaikan cetak nota"),
    ]);
    let answer = send(&f.app, upload_request(body, Some(&f.cookie))).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    let row = &rows(&f.db)[0];
    assert_eq!(
        (row.version.as_str(), row.notes.as_str()),
        ("1.0.1", "Perbaikan cetak nota")
    );
}

#[tokio::test]
async fn an_empty_file_part_is_no_file() {
    // A browser sends an empty `file` part when no file was chosen.
    let f = fixture().await;
    let answer = upload(&f, VERSION, "", &[]).await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        answer.body.contains("Pilih file installer (.exe)."),
        "{}",
        answer.body
    );
    assert!(!answer.body.contains(NOT_EXE));
    assert!(files(f.dir.path()).is_empty());
    assert!(rows(&f.db).is_empty());
}

#[tokio::test]
async fn hapus_that_cannot_remove_the_file_changes_nothing() {
    let f = fixture().await;
    upload(&f, VERSION, "", &installer(2048)).await;
    // Something that cannot be unlinked as a file stands at the installer's name.
    let target = f.dir.path().join("release-1.exe");
    std::fs::remove_file(&target).unwrap();
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("keep"), b"x").unwrap();

    let answer = act(&f, 1, "hapus").await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(states(&f.db), [(1, "draf".to_owned())], "the row stays");
    assert_eq!(actions(&f.db), ["rilis_unggah"], "nothing logged");

    // Once the name is a file again, 'Hapus' removes both.
    std::fs::remove_dir_all(&target).unwrap();
    std::fs::write(&target, installer(2048)).unwrap();
    let answer = act(&f, 1, "hapus").await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert!(rows(&f.db).is_empty());
    assert!(files(f.dir.path()).is_empty());
}
