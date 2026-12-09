//! *Prospek* (list, filters, edit, Chat WhatsApp, 'Hapus data'), the message templates and
//! `stb-web lead-expire` (RFC-0008 §5, ADR-0126 §3–§5, rulings W9 and W11; plan 2 Task 5).

mod common;

use std::process::Command;

use axum::Router;
use axum::http::StatusCode;
use common::*;
use rusqlite::{Connection, params};
use stb_web::db::Db;
use stb_web::prospek::{self, UNKNOWN_PLACEHOLDER};
use stb_web::web::router;
use tempfile::TempDir;

const CLIENT: &str = "203.0.113.7";

struct Fixture {
    db: Db,
    app: Router,
    cookie: String,
    csrf: String,
    _dir: TempDir,
}

async fn fixture() -> Fixture {
    let db = db_with_owner();
    let clock = TestClock::new();
    let dir = tempfile::tempdir().unwrap();
    let app = router(test_state(db.clone(), dir.path(), clock.clone()));
    let (cookie, csrf) = sign_in(&app, &clock, CLIENT).await;
    Fixture {
        db,
        app,
        cookie,
        csrf,
        _dir: dir,
    }
}

/// A lead as the tests need it.
struct Lead<'a> {
    kind: &'a str,
    name: &'a str,
    whatsapp: &'a str,
    store: &'a str,
    email: Option<&'a str>,
    status: &'a str,
    notes: &'a str,
    signup: &'a str,
    download: Option<&'a str>,
}

impl Default for Lead<'_> {
    fn default() -> Self {
        Lead {
            kind: "trial",
            name: "Nama",
            whatsapp: "+6281200000000",
            store: "Toko",
            email: None,
            status: "baru",
            notes: "",
            signup: "2026-12-01T03:00:00Z",
            download: None,
        }
    }
}

fn insert(conn: &Connection, lead: Lead<'_>) -> i64 {
    conn.query_row(
        "INSERT INTO lead (kind, name, whatsapp, store_name, email, consent_at, status, notes,
                           created_at, last_signup_at, last_download_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?6, ?6, ?9) RETURNING id",
        params![
            lead.kind,
            lead.name,
            lead.whatsapp,
            lead.store,
            lead.email,
            lead.signup,
            lead.status,
            lead.notes,
            lead.download
        ],
        |row| row.get(0),
    )
    .unwrap()
}

fn count(db: &Db, sql: &str) -> i64 {
    db.lock_blocking()
        .query_row(sql, [], |row| row.get(0))
        .unwrap()
}

/// Every `admin_log` row as one text: action, subject and both JSON values.
fn admin_log_text(db: &Db) -> String {
    let conn = db.lock_blocking();
    let mut statement = conn
        .prepare(
            "SELECT action || ' ' || subject || ' ' || COALESCE(before_json, '') || ' ' ||
                    COALESCE(after_json, '') FROM admin_log",
        )
        .unwrap();
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n")
}

/// The positions of `names` in `body`, as `>name<` text; panics when one is missing.
fn positions(body: &str, names: &[&str]) -> Vec<usize> {
    names
        .iter()
        .map(|name| {
            body.find(&format!(">{name}<"))
                .unwrap_or_else(|| panic!("{name} is not on the page"))
        })
        .collect()
}

fn shows(body: &str, name: &str) -> bool {
    body.contains(&format!(">{name}<"))
}

/// Lead `id`'s stored `created_at` (RFC 3339 UTC).
fn created_at(db: &Db, id: i64) -> String {
    db.lock_blocking()
        .query_row("SELECT created_at FROM lead WHERE id = ?1", [id], |row| {
            row.get(0)
        })
        .unwrap()
}

#[tokio::test]
async fn list_filters_and_sorts() {
    let f = fixture().await;
    {
        let conn = f.db.lock_blocking();
        // T0 is 9 December 2026, 10:00 WIB.
        for (name, number, status, signup, download) in [
            // Day 13 (2 left) and day 2 (13 left): running, fewest days left first.
            (
                "Budi",
                "+6281200000002",
                "baru",
                "2026-12-08T03:00:00Z",
                Some("2026-12-08T03:00:00Z"),
            ),
            (
                "Ani",
                "+6281200000001",
                "dihubungi",
                "2026-11-27T03:00:00Z",
                Some("2026-11-27T03:00:00Z"),
            ),
            // No download yet: newest sign-up first.
            (
                "Citra",
                "+6281200000003",
                "baru",
                "2026-12-01T03:00:00Z",
                None,
            ),
            (
                "Dedi",
                "+6281200000004",
                "demo",
                "2026-12-05T03:00:00Z",
                None,
            ),
            // Ended (day 39 and day 20): latest end first.
            (
                "Eko",
                "+6281200000005",
                "baru",
                "2026-11-01T03:00:00Z",
                Some("2026-11-01T03:00:00Z"),
            ),
            (
                "Fajar",
                "+6281200000006",
                "baru",
                "2026-11-20T03:00:00Z",
                Some("2026-11-20T03:00:00Z"),
            ),
            // Hidden by 'Aktif'.
            (
                "Gita",
                "+6281200000007",
                "beli",
                "2026-12-08T03:00:00Z",
                Some("2026-12-08T03:00:00Z"),
            ),
            (
                "Hadi",
                "+6281200000008",
                "tidak tertarik",
                "2026-12-08T03:00:00Z",
                None,
            ),
        ] {
            insert(
                &conn,
                Lead {
                    name,
                    whatsapp: number,
                    status,
                    signup,
                    download,
                    ..Lead::default()
                },
            );
        }
        for (name, number, store, signup) in [
            (
                "Wati",
                "+6281300000001",
                "Toko Diskon 100%",
                "2026-11-01T03:00:00Z",
            ),
            (
                "Wawan",
                "+6281300000002",
                "Toko Diskon 1000",
                "2026-12-01T03:00:00Z",
            ),
        ] {
            insert(
                &conn,
                Lead {
                    kind: "waitlist",
                    name,
                    whatsapp: number,
                    store,
                    signup,
                    ..Lead::default()
                },
            );
        }
    }

    let page = send(&f.app, get("/admin/prospek", Some(&f.cookie))).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert!(page.body.contains("Sisa trial (perkiraan)"));
    let order = positions(
        &page.body,
        &["Ani", "Budi", "Dedi", "Citra", "Fajar", "Eko"],
    );
    assert!(order.is_sorted(), "W11 order: {order:?}");
    for hidden in ["Gita", "Hadi", "Wati", "Wawan"] {
        assert!(!shows(&page.body, hidden), "{hidden} shown by default");
    }
    // Days left: 2, 13, and the ended and not-downloaded wording.
    assert!(page.body.contains("2 hari"));
    assert!(page.body.contains("13 hari"));
    assert!(page.body.contains("Selesai"));
    assert!(page.body.contains("Belum unduh"));

    let all = send(&f.app, get("/admin/prospek?status=semua", Some(&f.cookie))).await;
    assert!(shows(&all.body, "Gita") && shows(&all.body, "Hadi"));
    let beli = send(&f.app, get("/admin/prospek?status=beli", Some(&f.cookie))).await;
    assert!(shows(&beli.body, "Gita"));
    assert!(!shows(&beli.body, "Ani") && !shows(&beli.body, "Hadi"));
    let tidak = send(
        &f.app,
        get("/admin/prospek?status=tidak+tertarik", Some(&f.cookie)),
    )
    .await;
    assert!(shows(&tidak.body, "Hadi") && !shows(&tidak.body, "Gita"));

    let waitlist = send(
        &f.app,
        get("/admin/prospek?jenis=waitlist", Some(&f.cookie)),
    )
    .await;
    assert_eq!(waitlist.status, StatusCode::OK);
    let order = positions(&waitlist.body, &["Wawan", "Wati"]);
    assert!(order.is_sorted(), "waitlist newest first: {order:?}");
    assert!(!shows(&waitlist.body, "Ani"));
    assert!(!waitlist.body.contains("Sisa trial (perkiraan)"));

    // `%` is matched literally.
    let found = send(
        &f.app,
        get("/admin/prospek?jenis=waitlist&q=100%25", Some(&f.cookie)),
    )
    .await;
    assert!(shows(&found.body, "Wati"));
    assert!(!shows(&found.body, "Wawan"));

    // A number typed the local way finds the stored +62 number; email and store match too.
    let by_number = send(
        &f.app,
        get("/admin/prospek?q=0812-0000-0004", Some(&f.cookie)),
    )
    .await;
    assert!(shows(&by_number.body, "Dedi"));
    assert!(!shows(&by_number.body, "Ani"));

    let none = send(&f.app, get("/admin/prospek?q=zzz", Some(&f.cookie))).await;
    assert_eq!(none.status, StatusCode::OK);
    assert!(none.body.contains("Tidak ada prospek yang cocok"));
}

#[tokio::test]
async fn edit_logs_status_but_not_notes() {
    let f = fixture().await;
    let id = insert(
        &f.db.lock_blocking(),
        Lead {
            name: "Siti Rahasia",
            whatsapp: "+6281277776666",
            ..Lead::default()
        },
    );
    let uri = format!("/admin/prospek/{id}");
    let form = |csrf: &str, status: &str, notes: &str| {
        format!(
            "csrf={csrf}&status={}&notes={}",
            encode(status),
            encode(notes)
        )
    };

    // Without the session's CSRF token nothing changes.
    let refused = send(
        &f.app,
        post(&uri, &form("0", "dihubungi", "x"), CLIENT, Some(&f.cookie)),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    // An unknown status is refused with the form.
    let bad = send(
        &f.app,
        post(&uri, &form(&f.csrf, "lunas", "x"), CLIENT, Some(&f.cookie)),
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(bad.body.contains("Pilih status"));
    // Notes over the limit too.
    let long = send(
        &f.app,
        post(
            &uri,
            &form(&f.csrf, "dihubungi", &"x".repeat(2001)),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(long.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        count(
            &f.db,
            "SELECT count(*) FROM lead WHERE status = 'baru' AND notes = ''"
        ),
        1
    );

    let saved = send(
        &f.app,
        post(
            &uri,
            &form(&f.csrf, "dihubungi", "Catatan rahasia: minta demo Senin"),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER);
    assert_eq!(
        saved.location(),
        Some(format!("/admin/prospek/{id}?selesai=ubah").as_str())
    );
    let (status, notes): (String, String) =
        f.db.lock_blocking()
            .query_row(
                "SELECT status, notes FROM lead WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
    assert_eq!(
        (status.as_str(), notes.as_str()),
        ("dihubungi", "Catatan rahasia: minta demo Senin")
    );
    let page = send(&f.app, get(&format!("{uri}?selesai=ubah"), Some(&f.cookie))).await;
    assert!(page.body.contains("Perubahan disimpan."));

    let (subject, before, after): (String, String, String) = f
        .db
        .lock_blocking()
        .query_row(
            "SELECT subject, before_json, after_json FROM admin_log WHERE action = 'prospek_ubah'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    // Lead ids are reused after a deletion: the subject names the lead's creation time too.
    assert_eq!(
        subject,
        format!("lead #{id} (dibuat {})", created_at(&f.db, id))
    );
    assert_eq!(before, r#"{"status":"baru"}"#);
    assert_eq!(after, r#"{"notes_changed":true,"status":"dihubungi"}"#);

    // Saving the same values again changes nothing and logs nothing.
    send(
        &f.app,
        post(
            &uri,
            &form(&f.csrf, "dihubungi", "Catatan rahasia: minta demo Senin"),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(
        count(
            &f.db,
            "SELECT count(*) FROM admin_log WHERE action = 'prospek_ubah'"
        ),
        1
    );
    let log = admin_log_text(&f.db);
    for secret in ["rahasia", "Rahasia", "77776666"] {
        assert!(!log.contains(secret), "admin_log holds {secret:?}: {log}");
    }

    // An unknown lead is 404.
    let missing = send(
        &f.app,
        post(
            &format!("/admin/prospek/{}", id + 99),
            &form(&f.csrf, "baru", ""),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn chat_link_uses_the_stage_template() {
    let f = fixture().await;
    let (trial, waitlist) = {
        let conn = f.db.lock_blocking();
        // Downloaded on 3 December (WIB): 9 December is day 7, 8 days left.
        let trial = insert(
            &conn,
            Lead {
                name: "Bu Sri",
                store: "TB Sinar & Putra",
                whatsapp: "+6281234567890",
                download: Some("2026-12-03T03:00:00Z"),
                ..Lead::default()
            },
        );
        let waitlist = insert(
            &conn,
            Lead {
                kind: "waitlist",
                name: "Pak Joko",
                store: "TB Joko",
                whatsapp: "+6281399998888",
                ..Lead::default()
            },
        );
        (trial, waitlist)
    };
    let text = |stage: &str| -> String {
        f.db.lock_blocking()
            .query_row(
                "SELECT text FROM message_template WHERE stage = ?1",
                [stage],
                |row| row.get(0),
            )
            .unwrap()
    };
    let trial_link = prospek::wa_link(
        "+6281234567890",
        &prospek::fill(&text("hari_7"), "Bu Sri", "TB Sinar & Putra", Some(8)),
    );
    let waitlist_link = prospek::wa_link(
        "+6281399998888",
        &prospek::fill(&text("waitlist"), "Pak Joko", "TB Joko", None),
    );

    let list = send(&f.app, get("/admin/prospek", Some(&f.cookie))).await;
    assert!(list.body.contains(&trial_link), "{}", list.body);
    assert!(list.body.contains(r#"target="_blank""#));
    let detail = send(
        &f.app,
        get(&format!("/admin/prospek/{trial}"), Some(&f.cookie)),
    )
    .await;
    assert_eq!(detail.status, StatusCode::OK);
    assert!(detail.body.contains(&trial_link));
    assert!(detail.body.contains("Hari 7"));
    let waitlist_list = send(
        &f.app,
        get("/admin/prospek?jenis=waitlist", Some(&f.cookie)),
    )
    .await;
    assert!(waitlist_list.body.contains(&waitlist_link));
    let waitlist_detail = send(
        &f.app,
        get(&format!("/admin/prospek/{waitlist}"), Some(&f.cookie)),
    )
    .await;
    assert!(waitlist_detail.body.contains(&waitlist_link));

    // An edited template is used at once.
    let saved = send(
        &f.app,
        post(
            "/admin/prospek/pesan",
            &format!(
                "csrf={}&stage=hari_7&text={}",
                f.csrf,
                encode("Halo {nama}, sisa {sisa_hari} hari.")
            ),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER);
    let list = send(&f.app, get("/admin/prospek", Some(&f.cookie))).await;
    assert!(list.body.contains(&prospek::wa_link(
        "+6281234567890",
        "Halo Bu Sri, sisa 8 hari."
    )));
}

#[tokio::test]
async fn hapus_removes_lead_tokens_and_keeps_no_personal_log() {
    let f = fixture().await;
    let id = {
        let conn = f.db.lock_blocking();
        let id = insert(
            &conn,
            Lead {
                name: "Rina Pribadi",
                whatsapp: "+6281255554444",
                store: "TB Pribadi",
                email: Some("rina@pribadi.id"),
                notes: "Catatan pribadi",
                download: Some("2026-12-03T03:00:00Z"),
                ..Lead::default()
            },
        );
        conn.execute_batch(&format!(
            "INSERT INTO release (version, size_bytes, sha256, state, uploaded_at, state_changed_at)
             VALUES ('1.0.0', 1, 'x', 'publik', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
             INSERT INTO download_token (token_sha256, lead_id, release_id, created_at, used_at)
             VALUES ('a', {id}, 1, '2026-12-03T03:00:00Z', '2026-12-03T03:00:00Z'),
                    ('b', {id}, 1, '2026-12-08T03:00:00Z', NULL);"
        ))
        .unwrap();
        id
    };
    let uri = format!("/admin/prospek/{id}");
    // An edit first, so the log has a row about this lead.
    let edited = send(
        &f.app,
        post(
            &uri,
            &format!(
                "csrf={}&status=dihubungi&notes={}",
                f.csrf,
                encode("Catatan pribadi 2")
            ),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(edited.status, StatusCode::SEE_OTHER);

    let hapus = format!("{uri}/hapus");
    // No session: refused before anything.
    let anonymous = send(&f.app, post(&hapus, "yakin=ya", CLIENT, None)).await;
    assert_eq!(anonymous.status, StatusCode::FORBIDDEN);
    // No CSRF token, or no confirmation: nothing is deleted.
    let no_csrf = send(&f.app, post(&hapus, "yakin=ya", CLIENT, Some(&f.cookie))).await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    let unconfirmed = send(
        &f.app,
        post(&hapus, &format!("csrf={}", f.csrf), CLIENT, Some(&f.cookie)),
    )
    .await;
    assert_eq!(unconfirmed.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(count(&f.db, "SELECT count(*) FROM lead"), 1);
    let created = created_at(&f.db, id);

    let deleted = send(
        &f.app,
        post(
            &hapus,
            &format!("csrf={}&yakin=ya", f.csrf),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::SEE_OTHER);
    assert_eq!(deleted.location(), Some("/admin/prospek?selesai=hapus"));
    assert_eq!(count(&f.db, "SELECT count(*) FROM lead"), 0);
    assert_eq!(count(&f.db, "SELECT count(*) FROM download_token"), 0);
    let list = send(&f.app, get("/admin/prospek?selesai=hapus", Some(&f.cookie))).await;
    assert!(list.body.contains("Data prospek dihapus."));

    let subject: String =
        f.db.lock_blocking()
            .query_row(
                "SELECT subject FROM admin_log WHERE action = 'prospek_hapus'",
                [],
                |row| row.get(0),
            )
            .unwrap();
    assert_eq!(subject, format!("lead #{id} (dibuat {created})"));
    let log = admin_log_text(&f.db);
    for secret in [
        "Rina",
        "Pribadi",
        "pribadi",
        "6281255554444",
        "55554444",
        "rina@",
    ] {
        assert!(!log.contains(secret), "admin_log holds {secret:?}: {log}");
    }

    // The lead is gone everywhere.
    let gone = send(&f.app, get(&uri, Some(&f.cookie))).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    let again = send(
        &f.app,
        post(
            &hapus,
            &format!("csrf={}&yakin=ya", f.csrf),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn template_edit_is_validated_and_logged() {
    let f = fixture().await;
    let stored = |db: &Db| -> String {
        db.lock_blocking()
            .query_row(
                "SELECT text FROM message_template WHERE stage = 'hari_3'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    let seeded = stored(&f.db);
    let pesan = |csrf: &str, stage: &str, text: &str| {
        format!("csrf={csrf}&stage={stage}&text={}", encode(text))
    };

    let page = send(&f.app, get("/admin/prospek/pesan", Some(&f.cookie))).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.header("cache-control"), Some("no-store"));
    for label in [
        "Hari 1",
        "Hari 3",
        "Hari 7",
        "Hari 12",
        "Hari 14",
        "Setelah trial",
        "Waitlist",
    ] {
        assert!(page.body.contains(label), "{label}");
    }
    assert!(
        page.body
            .contains("Sudah sempat mencatat kasbon pelanggan?")
    );

    for (text, message) in [
        ("Halo {x}", UNKNOWN_PLACEHOLDER),
        ("   ", "Teks pesan wajib diisi."),
        (
            &"a".repeat(1001),
            "Teks pesan paling banyak 1.000 karakter.",
        ),
    ] {
        let refused = send(
            &f.app,
            post(
                "/admin/prospek/pesan",
                &pesan(&f.csrf, "hari_3", text),
                CLIENT,
                Some(&f.cookie),
            ),
        )
        .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(refused.body.contains(message), "{message}");
    }
    let forbidden = send(
        &f.app,
        post(
            "/admin/prospek/pesan",
            &pesan("0", "hari_3", "Halo {nama}"),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    let unknown = send(
        &f.app,
        post(
            "/admin/prospek/pesan",
            &pesan(&f.csrf, "hari_8", "Halo {nama}"),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(stored(&f.db), seeded);
    assert_eq!(
        count(
            &f.db,
            "SELECT count(*) FROM admin_log WHERE action = 'pesan_ubah'"
        ),
        0
    );

    let saved = send(
        &f.app,
        post(
            "/admin/prospek/pesan",
            &pesan(
                &f.csrf,
                "hari_3",
                "Halo {nama} dari {toko}.\r\nSisa {sisa_hari} hari.",
            ),
            CLIENT,
            Some(&f.cookie),
        ),
    )
    .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER);
    assert_eq!(
        saved.location(),
        Some("/admin/prospek/pesan?selesai=hari_3#hari_3")
    );
    assert_eq!(
        stored(&f.db),
        "Halo {nama} dari {toko}.\nSisa {sisa_hari} hari."
    );
    let page = send(
        &f.app,
        get("/admin/prospek/pesan?selesai=hari_3", Some(&f.cookie)),
    )
    .await;
    assert!(page.body.contains("Pesan Hari 3 disimpan."));

    let (subject, before, after): (String, String, String) = f
        .db
        .lock_blocking()
        .query_row(
            "SELECT subject, before_json, after_json FROM admin_log WHERE action = 'pesan_ubah'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(subject, "message_template hari_3");
    assert_eq!(before, serde_json::json!({ "text": seeded }).to_string());
    assert_eq!(
        after,
        serde_json::json!({ "text": "Halo {nama} dari {toko}.\nSisa {sisa_hari} hari." })
            .to_string()
    );
}

#[tokio::test]
async fn lead_fields_are_escaped_on_every_admin_page() {
    let f = fixture().await;
    let id = insert(
        &f.db.lock_blocking(),
        Lead {
            name: "<script>alert(1)</script>",
            store: "<b>Toko</b>",
            email: Some("x@y.id\"><img src=x>"),
            notes: "<img src=x onerror=alert(2)>",
            ..Lead::default()
        },
    );
    f.db.lock_blocking()
        .execute(
            "UPDATE message_template SET text = '<script>alert(3)</script> {nama}'
             WHERE stage = 'hari_1'",
            [],
        )
        .unwrap();
    for uri in [
        "/admin/prospek".to_owned(),
        "/admin/prospek?status=semua&q=%3Cscript%3E".to_owned(),
        format!("/admin/prospek/{id}"),
        "/admin/prospek/pesan".to_owned(),
    ] {
        let page = send(&f.app, get(&uri, Some(&f.cookie))).await;
        assert_eq!(page.status, StatusCode::OK, "{uri}");
        for raw in ["<script>alert", "<b>Toko", "<img src=x"] {
            assert!(!page.body.contains(raw), "{uri} shows {raw:?} unescaped");
        }
        assert!(page.body.contains("&#60;script&#62;"), "{uri}");
    }
}

#[tokio::test]
async fn prospek_pages_need_a_session() {
    let f = fixture().await;
    for uri in ["/admin/prospek", "/admin/prospek/1", "/admin/prospek/pesan"] {
        let answer = send(&f.app, get(uri, None)).await;
        assert_eq!(answer.status, StatusCode::SEE_OTHER, "{uri}");
        assert_eq!(answer.location(), Some("/admin/masuk"));
    }
    for uri in ["/admin/prospek/1", "/admin/prospek/pesan"] {
        let answer = send(&f.app, post(uri, "", CLIENT, None)).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{uri}");
    }
    let not_a_number = send(&f.app, get("/admin/prospek/abc", Some(&f.cookie))).await;
    assert_eq!(not_a_number.status, StatusCode::NOT_FOUND);
}

#[test]
fn lead_expire_cli_prints_only_a_count() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stb.db");
    {
        let db = Db::open(&path).unwrap();
        let conn = db.lock_blocking();
        insert(
            &conn,
            Lead {
                name: "Budi Lama",
                whatsapp: "+6281211112222",
                store: "TB Lama",
                email: Some("budi@lama.id"),
                signup: "2020-01-01T00:00:00Z",
                ..Lead::default()
            },
        );
        insert(
            &conn,
            Lead {
                name: "Ani Baru",
                whatsapp: "+6281233334444",
                signup: "2099-01-01T00:00:00Z",
                ..Lead::default()
            },
        );
    }
    let output = Command::new(env!("CARGO_BIN_EXE_stb-web"))
        .arg("lead-expire")
        .env("STB_DATABASE_PATH", &path)
        .env("RUST_LOG", "info")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "deleted 1 leads\n");
    let console = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    for secret in ["Budi", "Lama", "6281211112222", "budi@", "Ani"] {
        assert!(
            !console.contains(secret),
            "console shows {secret:?}: {console}"
        );
    }

    let db = Db::open(&path).unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM lead"), 1);
    let (user, subject, after): (Option<i64>, String, String) = db
        .lock_blocking()
        .query_row(
            "SELECT user_id, subject, after_json FROM admin_log WHERE action = 'lead_expire'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (user, subject.as_str(), after.as_str()),
        (None, "lead", r#"{"deleted":1}"#)
    );

    // Wrong arguments print the usage with exit 2.
    let usage = Command::new(env!("CARGO_BIN_EXE_stb-web"))
        .args(["lead-expire", "now"])
        .env("STB_DATABASE_PATH", &path)
        .output()
        .unwrap();
    assert_eq!(usage.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&usage.stderr).contains("stb-web lead-expire"));
}
