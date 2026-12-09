//! *Coba Gratis*: the public form and the pilot address, the trial lead, the thank-you page and
//! the home page switch (RFC-0008 §4; ADR-0005, ADR-0126 §1–§2; plan 2 Task 4, rulings W4, W7,
//! W8).

mod common;

use std::sync::Arc;

use axum::Router;
use common::*;
use stb_web::auth::session::sha256_hex;
use stb_web::db::Db;
use stb_web::release;
use stb_web::signer::Clock;
use stb_web::web::router;
use tempfile::TempDir;
use time::Duration;

const CLIENT: &str = "203.0.113.7";
const HOME_BUTTON: &str = "Coba Gratis 14 Hari";
const NEEDS: &str = "Windows 10 (21H2+) atau Windows 11, 64-bit, RAM 4 GB";
const THROTTLED: &str = "Terlalu banyak percobaan. Coba lagi nanti.";
const THANKS_PREFIX: &str = "/coba-gratis/terima-kasih?unduh=";
const PILOT_PREFIX: &str = "https://example.test/coba-gratis/pilot/";
const WAITLIST_ACTION: &str = r#"action="/waitlist""#;

struct Fixture {
    db: Db,
    clock: Arc<TestClock>,
    _dir: TempDir,
    app: Router,
}

fn fixture() -> Fixture {
    let db = db_with_owner();
    let clock = TestClock::new();
    let dir = tempfile::tempdir().unwrap();
    let app = router(test_state(db.clone(), dir.path(), clock.clone()));
    Fixture {
        db,
        clock,
        _dir: dir,
        app,
    }
}

/// A *Draf* release `version`; its file is not needed to open the form.
fn add_release(f: &Fixture, version: &str) -> i64 {
    release::insert(&f.db.lock_blocking(), version, "", 10, &"a".repeat(64), T0).unwrap()
}

/// Makes release `id` *Publik* through the release functions.
fn make_publik(f: &Fixture, id: i64) {
    let mut conn = f.db.lock_blocking();
    let tx = conn.transaction().unwrap();
    release::make_publik(&tx, id, f.clock.now_utc()).unwrap();
    tx.commit().unwrap();
}

/// Makes release `id` the *Pilot* with a known code through the release functions.
fn make_pilot(f: &Fixture, id: i64) -> String {
    let code = release::new_pilot_code().unwrap();
    let mut conn = f.db.lock_blocking();
    let tx = conn.transaction().unwrap();
    release::make_pilot(&tx, id, &sha256_hex(&code), f.clock.now_utc()).unwrap();
    tx.commit().unwrap();
    code
}

/// `POST /admin/rilis/<id>/<action>` as the signed-in owner.
async fn admin_act(f: &Fixture, id: i64, action: &str) -> Answer {
    let (cookie, csrf) = sign_in(&f.app, &f.clock, CLIENT).await;
    // The next sign-in needs a later TOTP step.
    f.clock.advance(Duration::seconds(30));
    send(
        &f.app,
        post(
            &format!("/admin/rilis/{id}/{action}"),
            &format!("csrf={csrf}"),
            CLIENT,
            Some(&cookie),
        ),
    )
    .await
}

/// The pilot code in the address *Rilis* shows once.
fn pilot_code_in(body: &str) -> String {
    let start = body.find(PILOT_PREFIX).expect("the pilot address") + PILOT_PREFIX.len();
    body[start..start + 32].to_owned()
}

/// A complete, valid form with `whatsapp` (already encoded) and the given name, store and
/// email.
fn form(name: &str, whatsapp: &str, store: &str, email: &str) -> String {
    format!(
        "name={}&whatsapp={whatsapp}&store_name={}&email={}&consent=true&source=instagram&website=",
        encode(name),
        encode(store),
        encode(email)
    )
}

fn budi() -> String {
    form("Budi Santoso", "0812-3456-7890", "TB Maju", "")
}

async fn submit(f: &Fixture, uri: &str, body: &str) -> Answer {
    send(&f.app, post(uri, body, CLIENT, None)).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Lead {
    id: i64,
    kind: String,
    name: String,
    whatsapp: String,
    store_name: String,
    email: Option<String>,
    source: Option<String>,
    status: String,
    notes: String,
    consent_at: String,
    created_at: String,
    last_signup_at: Option<String>,
    updated_at: Option<String>,
}

fn leads(db: &Db) -> Vec<Lead> {
    let conn = db.lock_blocking();
    let mut stmt = conn
        .prepare(
            "SELECT id, kind, name, whatsapp, store_name, email, source, status, notes, consent_at,
                    created_at, last_signup_at, updated_at
             FROM lead ORDER BY id",
        )
        .unwrap();
    stmt.query_map([], |r| {
        Ok(Lead {
            id: r.get(0)?,
            kind: r.get(1)?,
            name: r.get(2)?,
            whatsapp: r.get(3)?,
            store_name: r.get(4)?,
            email: r.get(5)?,
            source: r.get(6)?,
            status: r.get(7)?,
            notes: r.get(8)?,
            consent_at: r.get(9)?,
            created_at: r.get(10)?,
            last_signup_at: r.get(11)?,
            updated_at: r.get(12)?,
        })
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// Download tokens as (token SHA-256, lead id, release id, used_at).
fn tokens(db: &Db) -> Vec<(String, i64, i64, Option<String>)> {
    let conn = db.lock_blocking();
    let mut stmt = conn
        .prepare(
            "SELECT token_sha256, lead_id, release_id, used_at FROM download_token ORDER BY id",
        )
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// The token in a 303 to the thank-you page.
fn token_in(answer: &Answer) -> String {
    assert_eq!(answer.status.as_u16(), 303, "{}", answer.body);
    let location = answer.location().expect("a Location");
    let token = location
        .strip_prefix(THANKS_PREFIX)
        .unwrap_or_else(|| panic!("{location}"));
    assert_eq!(token.len(), 64, "{token}");
    assert!(
        token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{token}"
    );
    token.to_owned()
}

#[tokio::test]
async fn coba_gratis_waits_for_a_publik_release() {
    let f = fixture();

    // No release: the form is hidden and the home page keeps the waitlist.
    for request in [
        get("/coba-gratis", None),
        post("/coba-gratis", &budi(), CLIENT, None),
    ] {
        let answer = send(&f.app, request).await;
        assert_eq!(answer.status.as_u16(), 303, "{}", answer.body);
        assert_eq!(answer.location(), Some("/#daftar"));
    }
    assert!(leads(&f.db).is_empty());
    let home = send(&f.app, get("/", None)).await;
    assert!(home.body.contains(WAITLIST_ACTION), "{}", home.body);
    assert!(!home.body.contains(HOME_BUTTON), "{}", home.body);

    // A Pilot does not change the public site.
    let id = add_release(&f, "1.0.0-beta.1");
    make_pilot(&f, id);
    let home = send(&f.app, get("/", None)).await;
    assert!(home.body.contains(WAITLIST_ACTION));
    let answer = send(&f.app, get("/coba-gratis", None)).await;
    assert_eq!(answer.location(), Some("/#daftar"));

    // Publik: the button replaces the waitlist form, and keeps the visit's source.
    make_publik(&f, id);
    let home = send(&f.app, get("/?utm_source=Instagram", None)).await;
    assert_eq!(home.status.as_u16(), 200);
    assert!(home.body.contains(HOME_BUTTON), "{}", home.body);
    assert!(
        home.body
            .contains(r#"href="/coba-gratis?utm_source=instagram""#),
        "{}",
        home.body
    );
    assert!(!home.body.contains(WAITLIST_ACTION), "{}", home.body);
    assert!(home.body.contains(NEEDS), "{}", home.body);
    // Every class on the button has a rule in the stylesheet (it once had none, and showed
    // unstyled and off-centre).
    let css = std::fs::read_to_string("static/site.css").unwrap();
    let start = home.body.find(HOME_BUTTON).unwrap();
    let tag = &home.body[home.body[..start].rfind("<a ").unwrap()..start];
    let classes = tag
        .split(r#"class=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the button's classes");
    for class in classes.split_whitespace() {
        assert!(
            css.contains(&format!(".{class} {{")),
            "no rule for .{class}"
        );
    }
    let page = send(&f.app, get("/coba-gratis?utm_source=google", None)).await;
    assert_eq!(page.status.as_u16(), 200);
    assert!(
        page.body.contains(r#"action="/coba-gratis""#),
        "{}",
        page.body
    );
    assert!(page.body.contains(r#"name="source" value="google""#));
    assert!(page.body.contains(NEEDS));
    assert!(page.body.contains(r#"name="website""#));

    // 'Tarik' through Rilis brings the waitlist back (Review Focus 4).
    let answer = admin_act(&f, id, "tarik").await;
    assert_eq!(answer.location(), Some("/admin/rilis?selesai=tarik"));
    let home = send(&f.app, get("/", None)).await;
    assert!(home.body.contains(WAITLIST_ACTION), "{}", home.body);
    assert!(!home.body.contains(HOME_BUTTON));
    let answer = send(&f.app, get("/coba-gratis", None)).await;
    assert_eq!(answer.location(), Some("/#daftar"));
}

#[tokio::test]
async fn pilot_address_opens_the_form_while_pilot() {
    let f = fixture();
    let id = add_release(&f, "1.0.0-beta.1");
    let answer = admin_act(&f, id, "pilot").await;
    let code = pilot_code_in(&answer.body);
    let address = format!("/coba-gratis/pilot/{code}");

    let page = send(&f.app, get(&address, None)).await;
    assert_eq!(page.status.as_u16(), 200, "{}", page.body);
    assert!(
        page.body.contains(&format!(r#"action="{address}""#)),
        "{}",
        page.body
    );
    assert!(
        page.body
            .contains(r#"<meta name="robots" content="noindex">"#)
    );
    assert_eq!(page.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(page.header("cache-control"), Some("no-store"));
    // The public form is still hidden.
    let public = send(&f.app, get("/coba-gratis", None)).await;
    assert_eq!(public.location(), Some("/#daftar"));

    let token = token_in(&submit(&f, &address, &budi()).await);
    let rows = leads(&f.db);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "trial");
    // The posted utm source is not the pilot's source.
    assert_eq!(rows[0].source.as_deref(), Some("pilot"));
    assert_eq!(tokens(&f.db), [(sha256_hex(&token), rows[0].id, id, None)]);

    // Unknown codes and other shapes are the not-found page.
    for other in [
        "/coba-gratis/pilot/00000000000000000000000000000000",
        "/coba-gratis/pilot/xyz",
        &format!("/coba-gratis/pilot/{}", code.to_uppercase()),
    ] {
        let answer = send(&f.app, get(other, None)).await;
        assert_eq!(answer.status.as_u16(), 404, "{other}");
        assert!(answer.body.contains("Halaman tidak ditemukan"));
    }

    // 'Alamat baru': the old address stops, the new one works.
    let answer = admin_act(&f, id, "pilot").await;
    let new_code = pilot_code_in(&answer.body);
    assert_ne!(new_code, code);
    let old = send(&f.app, get(&address, None)).await;
    assert_eq!(old.status.as_u16(), 404);
    let old_post = submit(&f, &address, &budi()).await;
    assert_eq!(old_post.status.as_u16(), 404);
    assert_eq!(tokens(&f.db).len(), 1);
    let new_address = format!("/coba-gratis/pilot/{new_code}");
    let page = send(&f.app, get(&new_address, None)).await;
    assert_eq!(page.status.as_u16(), 200);

    // 'Tarik': the address stops (Review Focus 4).
    let answer = admin_act(&f, id, "tarik").await;
    assert_eq!(answer.location(), Some("/admin/rilis?selesai=tarik"));
    let page = send(&f.app, get(&new_address, None)).await;
    assert_eq!(page.status.as_u16(), 404);
    let post_after = submit(&f, &new_address, &budi()).await;
    assert_eq!(post_after.status.as_u16(), 404);
    assert_eq!(tokens(&f.db).len(), 1);
}

#[tokio::test]
async fn form_post_makes_a_trial_lead_and_a_token() {
    let f = fixture();
    let old = add_release(&f, "0.9.0");
    make_publik(&f, old);
    let id = add_release(&f, "1.0.0");
    make_publik(&f, id);

    let answer = submit(
        &f,
        "/coba-gratis",
        &form(
            "Budi Santoso",
            "0812-3456-7890",
            "TB Maju",
            "budi@example.co.id",
        ),
    )
    .await;
    let token = token_in(&answer);

    let rows = leads(&f.db);
    assert_eq!(rows.len(), 1);
    let lead = &rows[0];
    assert_eq!(
        (
            lead.kind.as_str(),
            lead.name.as_str(),
            lead.whatsapp.as_str(),
            lead.store_name.as_str(),
            lead.email.as_deref(),
            lead.source.as_deref(),
            lead.status.as_str(),
        ),
        (
            "trial",
            "Budi Santoso",
            "+6281234567890",
            "TB Maju",
            Some("budi@example.co.id"),
            Some("instagram"),
            "baru",
        )
    );
    let t0 = "2026-12-09T03:00:00Z";
    assert_eq!(lead.created_at, t0);
    assert_eq!(lead.consent_at, t0);
    assert_eq!(lead.last_signup_at.as_deref(), Some(t0));
    assert_eq!(lead.updated_at, None);
    // One unused token, for the current Publik release, stored only as its SHA-256.
    assert_eq!(tokens(&f.db), [(sha256_hex(&token), lead.id, id, None)]);

    let thanks = send(&f.app, get(&format!("{THANKS_PREFIX}{token}"), None)).await;
    assert_eq!(thanks.status.as_u16(), 200, "{}", thanks.body);
    let body = &thanks.body;
    assert!(
        body.contains(&format!(r#"href="/unduh/{token}""#)),
        "{body}"
    );
    assert!(body.contains("Unduh SistemTokoBangunan"), "{body}");
    for step in [
        "Buka file yang diunduh.",
        "Jika muncul &quot;Windows protected your PC&quot;, klik More info lalu Run anyway.",
        "Ikuti langkah pemasangan, lalu buka SistemTokoBangunan dari menu Start.",
    ] {
        let raw = step.replace("&quot;", "\"");
        assert!(body.contains(step) || body.contains(&raw), "{step}\n{body}");
    }
    assert!(body.contains(NEEDS), "{body}");
    assert!(
        body.contains(r#"href="https://wa.me/6281234567890""#),
        "{body}"
    );
    assert!(body.contains(r#"<meta name="robots" content="noindex">"#));
    assert!(
        !body.contains("<script"),
        "W4: nothing starts the download by itself"
    );
    assert_eq!(thanks.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(thanks.header("cache-control"), Some("no-store"));
    // Showing the page does not spend the token (W4).
    assert_eq!(tokens(&f.db)[0].3, None);

    // A missing or malformed token goes home.
    for uri in [
        "/coba-gratis/terima-kasih",
        "/coba-gratis/terima-kasih?unduh=",
        "/coba-gratis/terima-kasih?unduh=abc",
        &format!("{THANKS_PREFIX}{}", token.to_uppercase()),
        &format!("{THANKS_PREFIX}{token}0"),
    ] {
        let answer = send(&f.app, get(uri, None)).await;
        assert_eq!(answer.status.as_u16(), 303, "{uri}");
        assert_eq!(answer.location(), Some("/"), "{uri}");
    }
}

#[tokio::test]
async fn same_number_updates_the_trial_lead() {
    let f = fixture();
    let id = add_release(&f, "1.0.0");
    make_publik(&f, id);

    // A waitlist sign-up with the same number, then the first trial sign-up.
    let answer = send(&f.app, post("/waitlist", &budi(), CLIENT, None)).await;
    assert_eq!(answer.status.as_u16(), 303, "{}", answer.body);
    token_in(&submit(&f, "/coba-gratis", &budi()).await);
    let first = leads(&f.db);
    assert_eq!(first.len(), 2);
    let trial_id = first[1].id;
    f.db.lock_blocking()
        .execute(
            "UPDATE lead SET notes = 'telepon Senin', status = 'tidak tertarik' WHERE id = ?1",
            [trial_id],
        )
        .unwrap();

    // The same number typed another way, a day later, from another source.
    f.clock.advance(Duration::days(1));
    let again = "name=Budi+S.&whatsapp=%2B62+812+3456+7890&store_name=TB+Maju+Jaya\
                 &email=budi%40example.co.id&consent=true&source=google&website=";
    token_in(&submit(&f, "/coba-gratis", again).await);

    let rows = leads(&f.db);
    assert_eq!(rows.len(), 2, "one trial row and the separate waitlist row");
    assert_eq!(rows[0], first[0], "the waitlist row is untouched");
    let lead = &rows[1];
    assert_eq!(lead.id, trial_id);
    assert_eq!(lead.name, "Budi S.");
    assert_eq!(lead.store_name, "TB Maju Jaya");
    assert_eq!(lead.email.as_deref(), Some("budi@example.co.id"));
    let t1 = "2026-12-10T03:00:00Z";
    assert_eq!(lead.consent_at, t1);
    assert_eq!(lead.last_signup_at.as_deref(), Some(t1));
    assert_eq!(lead.updated_at.as_deref(), Some(t1));
    assert_eq!(lead.created_at, "2026-12-09T03:00:00Z");
    assert_eq!(lead.notes, "telepon Senin");
    assert_eq!(
        lead.source.as_deref(),
        Some("instagram"),
        "the first source stays"
    );
    assert_eq!(lead.status, "baru", "'tidak tertarik' comes back as 'baru'");
    // Each sign-up has its own token, both for this lead.
    let issued = tokens(&f.db);
    assert_eq!(issued.len(), 2);
    assert!(issued.iter().all(|t| t.1 == trial_id && t.2 == id));

    // Any other status stays.
    f.db.lock_blocking()
        .execute("UPDATE lead SET status = 'demo' WHERE id = ?1", [trial_id])
        .unwrap();
    token_in(&submit(&f, "/coba-gratis", &budi()).await);
    assert_eq!(leads(&f.db)[1].status, "demo");
}

#[tokio::test]
async fn repeated_waitlist_moves_only_last_signup() {
    let f = fixture();
    let first = form(
        "Pak Darto",
        "0812-3456-7890",
        "TB Maju",
        "darto@example.co.id",
    );
    let answer = send(&f.app, post("/waitlist", &first, CLIENT, None)).await;
    assert_eq!(answer.status.as_u16(), 303, "{}", answer.body);
    let before = leads(&f.db);
    assert_eq!(
        before[0].last_signup_at.as_deref(),
        Some("2026-12-09T03:00:00Z")
    );

    f.clock.advance(Duration::days(2));
    let again = form("Orang Lain", "%2B62+812+3456+7890", "Toko Lain", "");
    let answer = send(&f.app, post("/waitlist", &again, CLIENT, None)).await;
    assert_eq!(answer.status.as_u16(), 303, "{}", answer.body);

    let after = leads(&f.db);
    assert_eq!(after.len(), 1);
    assert_eq!(
        after[0],
        Lead {
            last_signup_at: Some("2026-12-11T03:00:00Z".into()),
            ..before[0].clone()
        }
    );
}

#[tokio::test]
async fn invalid_form_rerenders_with_422() {
    let f = fixture();
    let id = add_release(&f, "1.0.0");
    make_publik(&f, id);

    let answer = submit(
        &f,
        "/coba-gratis",
        &form("<b>Budi</b>", "021-5551234", "", "budi@example"),
    )
    .await;
    assert_eq!(answer.status.as_u16(), 422, "{}", answer.body);
    let body = &answer.body;
    for message in [
        "Nomor WhatsApp tidak valid",
        "Nama toko wajib diisi",
        "Format email tidak valid",
    ] {
        assert!(body.contains(message), "{message}\n{body}");
    }
    assert!(body.contains(r#"action="/coba-gratis""#), "{body}");
    assert!(body.contains(r#"value="021-5551234""#), "{body}");
    assert!(body.contains("&#60;b&#62;Budi&#60;/b&#62;"), "{body}");
    assert!(!body.contains("<b>Budi</b>"), "{body}");
    assert!(
        body.contains(r#"name="consent" value="true" checked"#),
        "{body}"
    );
    assert!(
        body.contains(r#"name="source" value="instagram""#),
        "{body}"
    );

    // No consent.
    let answer = submit(
        &f,
        "/coba-gratis",
        "name=Budi&whatsapp=0812-3456-7890&store_name=TB+Maju",
    )
    .await;
    assert_eq!(answer.status.as_u16(), 422);
    assert!(
        answer
            .body
            .contains("Centang persetujuan untuk melanjutkan")
    );

    // A body that cannot be decoded: the empty form.
    let answer = submit(
        &f,
        "/coba-gratis",
        "name=Budi&whatsapp=0812-3456-7890&store_name=TB+Maju&consent=on",
    )
    .await;
    assert_eq!(answer.status.as_u16(), 422);
    assert!(answer.body.contains(r#"action="/coba-gratis""#));
    assert!(!answer.body.contains("field-error"), "{}", answer.body);

    // On the pilot address, the form posts back to it.
    let pilot = add_release(&f, "1.1.0-beta.1");
    let code = make_pilot(&f, pilot);
    let address = format!("/coba-gratis/pilot/{code}");
    let answer = submit(&f, &address, &form("Budi", "021", "TB", "")).await;
    assert_eq!(answer.status.as_u16(), 422);
    assert!(answer.body.contains(&format!(r#"action="{address}""#)));
    assert!(answer.body.contains("Nomor WhatsApp tidak valid"));

    assert!(leads(&f.db).is_empty());
    assert!(tokens(&f.db).is_empty());
}

#[tokio::test]
async fn honeypot_stores_nothing() {
    let f = fixture();
    let id = add_release(&f, "1.0.0");
    make_publik(&f, id);
    let code = make_pilot(&f, add_release(&f, "1.1.0-beta.1"));

    for uri in [
        "/coba-gratis".to_owned(),
        format!("/coba-gratis/pilot/{code}"),
    ] {
        let body = budi().replace("website=", "website=http%3A%2F%2Fspam");
        let answer = submit(&f, &uri, &body).await;
        assert_eq!(answer.status.as_u16(), 303, "{}", answer.body);
        assert_eq!(answer.location(), Some("/"));
    }
    assert!(leads(&f.db).is_empty());
    assert!(tokens(&f.db).is_empty());
}

#[tokio::test]
async fn eleventh_post_in_10_minutes_is_429() {
    let f = fixture();
    let id = add_release(&f, "1.0.0");
    make_publik(&f, id);
    let code = make_pilot(&f, add_release(&f, "1.1.0-beta.1"));
    let pilot = format!("/coba-gratis/pilot/{code}");

    // Ten posts of any kind (valid, invalid, the pilot address) are allowed.
    for i in 0..10 {
        let answer = match i % 3 {
            0 => submit(&f, "/coba-gratis", &budi()).await,
            1 => submit(&f, "/coba-gratis", &form("Budi", "021", "TB", "")).await,
            _ => submit(&f, &pilot, &budi()).await,
        };
        assert_ne!(answer.status.as_u16(), 429, "post {i}");
    }
    let before = tokens(&f.db).len();

    for uri in ["/coba-gratis", pilot.as_str()] {
        let answer = submit(&f, uri, &budi()).await;
        assert_eq!(answer.status.as_u16(), 429, "{uri}");
        assert!(answer.body.contains(THROTTLED), "{}", answer.body);
        // The visitor's typing is kept.
        assert!(
            answer.body.contains(r#"value="Budi Santoso""#),
            "{}",
            answer.body
        );
    }
    assert_eq!(tokens(&f.db).len(), before, "nothing stored over the limit");

    // Another address is not limited, and the first one is free again after ten minutes.
    let other = send(&f.app, post("/coba-gratis", &budi(), "203.0.113.8", None)).await;
    token_in(&other);
    f.clock.advance(Duration::minutes(10));
    token_in(&submit(&f, "/coba-gratis", &budi()).await);
}
