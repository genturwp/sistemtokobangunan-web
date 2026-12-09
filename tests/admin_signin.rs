//! Back-office sign-in, sessions and sign-out (RFC-0008 §2, ADR-0124; plan 2 Task 2).

mod common;

use std::io;
use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use sha2::{Digest, Sha256};
use stb_web::admin_cli::{Prompt, admin_reset_password};
use stb_web::db::Db;
use stb_web::signer::Clock;
use stb_web::web::{Limits, router};
use time::Duration;

const FAILED: &str = "Nama pengguna, kata sandi, atau kode salah.";
const THROTTLED: &str = "Terlalu banyak percobaan. Coba lagi nanti.";
const CLIENT: &str = "203.0.113.7";

fn make_app(db: &Db, clock: &Arc<TestClock>) -> axum::Router {
    router(test_state(
        db.clone(),
        std::path::Path::new("/nonexistent/stb-web-releases"),
        clock.clone(),
    ))
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The admin log as (user_id, action, subject, after_json), oldest first.
fn admin_log(db: &Db) -> Vec<(Option<i64>, String, String, Option<String>)> {
    let conn = db.lock_blocking();
    let mut stmt = conn
        .prepare("SELECT user_id, action, subject, after_json FROM admin_log ORDER BY id")
        .unwrap();
    stmt.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn sessions(db: &Db) -> Vec<String> {
    let conn = db.lock_blocking();
    let mut stmt = conn
        .prepare("SELECT token_sha256 FROM admin_session ORDER BY id")
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

async fn try_sign_in(
    app: &axum::Router,
    username: &str,
    password: &str,
    code: &str,
    client: &str,
) -> Answer {
    send(
        app,
        post(
            "/admin/masuk",
            &sign_in_form(username, password, code),
            client,
            None,
        ),
    )
    .await
}

#[tokio::test]
async fn right_password_and_code_signs_in() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);

    let answer = try_sign_in(&app, USERNAME, PASSWORD, &code_at(T0), CLIENT).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(answer.location(), Some("/admin/prospek"));
    let cookie = set_cookie_value(&answer).unwrap();
    assert_eq!(cookie.len(), 64);
    assert!(
        cookie
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(
        answer.header("set-cookie").unwrap(),
        format!(
            "stb_admin={cookie}; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=28800"
        )
    );
    assert_eq!(answer.headers.get_all("set-cookie").iter().count(), 1);

    let stored = sessions(&db);
    assert_eq!(stored, [sha256_hex(&cookie)]);
    assert_ne!(stored[0], cookie);

    let log = admin_log(&db);
    let last = log.last().unwrap();
    assert_eq!(
        (last.0, last.1.as_str(), last.2.as_str()),
        (Some(1), "masuk", USERNAME)
    );

    let page = send(&app, get("/admin/prospek", Some(&cookie))).await;
    assert_eq!(page.status, StatusCode::OK);
    for label in ["Prospek", "Rilis", "Pesan WhatsApp", "Keluar"] {
        assert!(page.body.contains(label), "{label}");
    }
    assert_eq!(csrf_in(&page.body).len(), 64);
}

#[tokio::test]
async fn wrong_password_or_code_gives_one_message() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    let wrong_code = format!(
        "{:06}",
        (code_at(T0).parse::<u32>().unwrap() + 1) % 1_000_000
    );

    for (username, password, code) in [
        (USERNAME, "kata sandi yang salah", code_at(T0)),
        (USERNAME, PASSWORD, wrong_code.clone()),
        ("nobody", PASSWORD, code_at(T0)),
    ] {
        let answer = try_sign_in(&app, username, password, &code, CLIENT).await;
        assert!(answer.body.contains(FAILED), "{username}: {}", answer.body);
        assert!(answer.header("set-cookie").is_none());
        assert!(!answer.body.contains(password));
        // The username typed stays in the form.
        assert!(answer.body.contains(&format!(r#"value="{username}""#)));
    }
    assert!(sessions(&db).is_empty());

    let failures: Vec<_> = admin_log(&db)
        .into_iter()
        .filter(|(_, action, _, _)| action == "gagal_masuk")
        .collect();
    assert_eq!(failures.len(), 3);
    for (row, tried) in failures.iter().zip([USERNAME, USERNAME, "nobody"]) {
        assert_eq!(row.0, None);
        assert_eq!(row.2, tried);
        let after = row.3.as_deref().unwrap_or("");
        assert!(after.contains(CLIENT), "{after}");
        assert!(
            !after.contains("sandi") && !after.contains(&wrong_code),
            "{after}"
        );
    }

    // A username that cannot exist is logged as `(invalid)`, never as typed.
    let long = "x".repeat(100);
    try_sign_in(&app, &long, PASSWORD, &code_at(T0), "198.51.100.1").await;
    let last = admin_log(&db).pop().unwrap();
    assert_eq!(last.2, "(invalid)");
}

#[tokio::test]
async fn same_code_twice_is_refused() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);

    let code = code_at(T0);
    let first = try_sign_in(&app, USERNAME, PASSWORD, &code, CLIENT).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    let again = try_sign_in(&app, USERNAME, PASSWORD, &code, CLIENT).await;
    assert!(again.body.contains(FAILED), "{}", again.body);
    assert!(again.header("set-cookie").is_none());

    // The code of the step after (clock drift) signs in; the step before it is then refused.
    let next = code_at(T0 + Duration::seconds(30));
    let drift = try_sign_in(&app, USERNAME, PASSWORD, &next, CLIENT).await;
    assert_eq!(drift.status, StatusCode::SEE_OTHER);
    clock.advance(Duration::seconds(30));
    let older = try_sign_in(&app, USERNAME, PASSWORD, &code, CLIENT).await;
    assert!(older.body.contains(FAILED));
    assert_eq!(sessions(&db).len(), 2);
}

#[tokio::test]
async fn sixth_failure_in_15_minutes_is_throttled() {
    // Per client address: five failures under other names, so only the address is full.
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    for i in 0..5 {
        let name = format!("tamu{i}");
        let answer = try_sign_in(&app, &name, "salah salah salah", &code_at(T0), CLIENT).await;
        assert!(answer.body.contains(FAILED));
    }
    let throttled = try_sign_in(&app, USERNAME, PASSWORD, &code_at(T0), CLIENT).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.body.contains(THROTTLED), "{}", throttled.body);
    assert!(!throttled.body.contains(FAILED));
    assert!(throttled.header("set-cookie").is_none());
    // Nothing was verified: the code is still unused, and another address signs in with it.
    assert!(sessions(&db).is_empty());
    let elsewhere = try_sign_in(&app, USERNAME, PASSWORD, &code_at(T0), "192.0.2.50").await;
    assert_eq!(
        elsewhere.status,
        StatusCode::SEE_OTHER,
        "{}",
        elsewhere.body
    );

    clock.advance(Duration::minutes(15));
    let now = clock.now_utc();
    let answer = try_sign_in(&app, USERNAME, PASSWORD, &code_at(now), CLIENT).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);

    // Per username, across two addresses.
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    for (i, client) in ["198.51.100.1", "198.51.100.2"]
        .iter()
        .cycle()
        .take(5)
        .enumerate()
    {
        let answer = try_sign_in(&app, "Owner", "salah salah salah", &code_at(T0), client).await;
        assert!(answer.body.contains(FAILED), "try {i}");
    }
    let throttled = try_sign_in(&app, USERNAME, PASSWORD, &code_at(T0), "198.51.100.3").await;
    assert!(throttled.body.contains(THROTTLED), "{}", throttled.body);
    // Another username from those addresses is not held back.
    let other = try_sign_in(&app, "lain", PASSWORD, &code_at(T0), "198.51.100.1").await;
    assert!(other.body.contains(FAILED));

    clock.advance(Duration::minutes(15));
    let now = clock.now_utc();
    let answer = try_sign_in(&app, USERNAME, PASSWORD, &code_at(now), "198.51.100.3").await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
}

#[tokio::test]
async fn session_expires_after_8_hours() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    let (cookie, _) = sign_in(&app, &clock, CLIENT).await;

    clock.advance(Duration::hours(7) + Duration::minutes(59));
    let page = send(&app, get("/admin/prospek", Some(&cookie))).await;
    assert_eq!(page.status, StatusCode::OK);

    clock.advance(Duration::minutes(1));
    let page = send(&app, get("/admin/prospek", Some(&cookie))).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.location(), Some("/admin/masuk"));

    // The next sign-in deletes the expired session.
    sign_in(&app, &clock, CLIENT).await;
    assert_eq!(sessions(&db).len(), 1);
}

#[tokio::test]
async fn post_without_csrf_is_403() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    let (cookie, csrf) = sign_in(&app, &clock, CLIENT).await;
    clock.advance(Duration::seconds(30));
    let (_, other_csrf) = sign_in(&app, &clock, CLIENT).await;
    assert_ne!(csrf, other_csrf);
    let log_before = admin_log(&db).len();

    for body in [
        String::new(),
        "csrf=".to_owned(),
        format!("csrf={other_csrf}"),
        format!("csrf={}", &csrf[..63]),
    ] {
        let answer = send(&app, post("/admin/keluar", &body, CLIENT, Some(&cookie))).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{body}");
        assert!(answer.header("set-cookie").is_none());
    }
    assert_eq!(sessions(&db).len(), 2);
    assert_eq!(admin_log(&db).len(), log_before);
    let page = send(&app, get("/admin/prospek", Some(&cookie))).await;
    assert_eq!(page.status, StatusCode::OK);

    // No session at all: 403 for a POST, the sign-in page for a GET.
    let answer = send(
        &app,
        post("/admin/keluar", &format!("csrf={csrf}"), CLIENT, None),
    )
    .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    let answer = send(&app, get("/admin/prospek", None)).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(answer.location(), Some("/admin/masuk"));
    // A cookie that is not a token is no session either.
    let answer = send(&app, get("/admin/prospek", Some("abc"))).await;
    assert_eq!(answer.location(), Some("/admin/masuk"));
}

#[tokio::test]
async fn sign_out_ends_the_session() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    let (cookie, csrf) = sign_in(&app, &clock, CLIENT).await;

    let answer = send(
        &app,
        post(
            "/admin/keluar",
            &format!("csrf={csrf}"),
            CLIENT,
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(answer.location(), Some("/admin/masuk"));
    assert_eq!(
        answer.header("set-cookie"),
        Some("stb_admin=; HttpOnly; Secure; SameSite=Strict; Path=/admin; Max-Age=0")
    );
    assert!(sessions(&db).is_empty());
    let last = admin_log(&db).pop().unwrap();
    assert_eq!((last.0, last.1.as_str()), (Some(1), "keluar"));

    let page = send(&app, get("/admin/prospek", Some(&cookie))).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.location(), Some("/admin/masuk"));
}

#[tokio::test]
async fn admin_pages_are_no_store_and_noindex() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);

    let signin = send(&app, get("/admin/masuk", None)).await;
    assert_eq!(signin.status, StatusCode::OK);
    assert_eq!(signin.header("cache-control"), Some("no-store"));
    assert!(
        signin
            .body
            .contains(r#"<meta name="robots" content="noindex">"#)
    );
    assert!(signin.body.contains(r#"autocomplete="current-password""#));
    assert!(signin.body.contains(r#"autocomplete="one-time-code""#));

    let root = send(&app, get("/admin", None)).await;
    assert_eq!(root.status, StatusCode::SEE_OTHER);
    assert_eq!(root.location(), Some("/admin/prospek"));
    assert_eq!(root.header("cache-control"), Some("no-store"));

    let (cookie, _) = sign_in(&app, &clock, CLIENT).await;
    let page = send(&app, get("/admin/prospek", Some(&cookie))).await;
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert!(
        page.body
            .contains(r#"<meta name="robots" content="noindex">"#)
    );
    assert!(
        page.body
            .contains(r#"<form method="post" action="/admin/keluar""#)
    );

    // Signed in, the sign-in page sends the owner on to Prospek.
    let signin = send(&app, get("/admin/masuk", Some(&cookie))).await;
    assert_eq!(signin.status, StatusCode::SEE_OTHER);
    assert_eq!(signin.location(), Some("/admin/prospek"));
}

/// Answers the reset command's two password prompts.
struct NewPassword;

impl Prompt for NewPassword {
    fn secret(&mut self, _label: &str) -> io::Result<String> {
        Ok("kata sandi yang baru sekali".to_owned())
    }

    fn line(&mut self, _label: &str) -> io::Result<String> {
        unreachable!("no line prompt")
    }
}

#[tokio::test]
async fn a_reset_ends_a_signed_in_session() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    let (cookie, _) = sign_in(&app, &clock, CLIENT).await;

    let reset_db = db.clone();
    tokio::task::spawn_blocking(move || {
        admin_reset_password(&reset_db, USERNAME, &mut NewPassword, T0).unwrap();
    })
    .await
    .unwrap();

    let page = send(&app, get("/admin/prospek", Some(&cookie))).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.location(), Some("/admin/masuk"));
}

#[tokio::test]
async fn concurrent_wrong_posts_are_limited_to_five() {
    let db = db_with_owner();
    let clock = TestClock::new();
    // Enough check places for all eight, so only the address and username limits refuse.
    let mut state = test_state(
        db.clone(),
        std::path::Path::new("/nonexistent/stb-web-releases"),
        clock.clone(),
    );
    state.limits = Arc::new(Limits {
        signin_verifies: Arc::new(tokio::sync::Semaphore::new(8)),
        ..Limits::default()
    });
    let app = router(state);

    let mut posts = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let app = app.clone();
        posts.spawn(async move {
            try_sign_in(&app, USERNAME, "salah salah salah", &code_at(T0), CLIENT)
                .await
                .status
        });
    }
    let mut statuses = Vec::new();
    while let Some(status) = posts.join_next().await {
        statuses.push(status.unwrap());
    }
    let failed = statuses
        .iter()
        .filter(|status| **status == StatusCode::UNPROCESSABLE_ENTITY)
        .count();
    let throttled = statuses
        .iter()
        .filter(|status| **status == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!((failed, throttled), (5, 3), "{statuses:?}");
    let logged = admin_log(&db)
        .iter()
        .filter(|(_, action, _, _)| action == "gagal_masuk")
        .count();
    assert_eq!(logged, 5);
}

#[tokio::test]
async fn two_simultaneous_posts_with_one_code_make_one_session() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    let code = code_at(T0);

    let (first, second) = tokio::join!(
        try_sign_in(&app, USERNAME, PASSWORD, &code, CLIENT),
        try_sign_in(&app, USERNAME, PASSWORD, &code, "198.51.100.9"),
    );
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::SEE_OTHER, StatusCode::UNPROCESSABLE_ENTITY]
    );
    assert_eq!(sessions(&db).len(), 1);
}

#[tokio::test]
async fn a_success_frees_its_reserved_places() {
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    // Four failures, then six successes (one per step): a success counts against nothing.
    for _ in 0..4 {
        try_sign_in(&app, USERNAME, "salah salah salah", &code_at(T0), CLIENT).await;
    }
    for _ in 0..6 {
        let now = clock.now_utc();
        let answer = try_sign_in(&app, USERNAME, PASSWORD, &code_at(now), CLIENT).await;
        assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
        clock.advance(Duration::seconds(30));
    }
    // The fifth failure is still allowed and answered; the sixth is throttled.
    let fifth = try_sign_in(&app, USERNAME, "salah salah salah", &code_at(T0), CLIENT).await;
    assert_eq!(fifth.status, StatusCode::UNPROCESSABLE_ENTITY);
    let sixth = try_sign_in(&app, USERNAME, "salah salah salah", &code_at(T0), CLIENT).await;
    assert_eq!(sixth.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn no_free_verify_is_429_and_counts_nothing() {
    // At most two Argon2id verifies run at once (RFC-0008 Risks: 1 GB of RAM). With both
    // places taken, a post is refused before anything is verified, counted or logged.
    let db = db_with_owner();
    let clock = TestClock::new();
    let state = test_state(
        db.clone(),
        std::path::Path::new("/nonexistent/stb-web-releases"),
        clock.clone(),
    );
    let verifies = state.limits.signin_verifies.clone();
    let app = router(state);
    let held = verifies.clone().try_acquire_many_owned(2).unwrap();

    for _ in 0..6 {
        let answer = try_sign_in(&app, USERNAME, PASSWORD, &code_at(T0), CLIENT).await;
        assert_eq!(
            answer.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{}",
            answer.body
        );
        assert!(answer.body.contains(THROTTLED), "{}", answer.body);
        assert!(answer.header("set-cookie").is_none());
    }
    assert!(admin_log(&db).is_empty(), "a refused post is not logged");
    assert!(sessions(&db).is_empty());

    // The refused posts kept no place on the address or the username: five failures are still
    // answered, the sixth is throttled.
    drop(held);
    assert_eq!(verifies.available_permits(), 2);
    for i in 0..5 {
        let answer = try_sign_in(&app, USERNAME, "salah salah salah", &code_at(T0), CLIENT).await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY, "try {i}");
    }
    let sixth = try_sign_in(&app, USERNAME, "salah salah salah", &code_at(T0), CLIENT).await;
    assert_eq!(sixth.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        verifies.available_permits(),
        2,
        "every verify gave its place back"
    );
}

#[tokio::test]
async fn a_code_typed_with_a_space_signs_in() {
    // Authenticator apps show `123 456`; typed as shown it is the same code.
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    let code = code_at(T0);
    let spaced = format!(" {} {} ", &code[..3], &code[3..]);
    let answer = try_sign_in(&app, USERNAME, PASSWORD, &spaced, CLIENT).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
}

#[tokio::test]
async fn a_failed_sign_in_logs_only_a_valid_username() {
    // A password typed into the username box must not stay in the admin log (or its backups).
    let db = db_with_owner();
    let clock = TestClock::new();
    let app = make_app(&db, &clock);
    for (i, typed) in [
        PASSWORD,
        "ab",
        "pemilik toko",
        &"x".repeat(100),
        "Owner",
        "tamu.2",
    ]
    .into_iter()
    .enumerate()
    {
        let client = format!("198.51.100.{}", i + 1);
        let answer = try_sign_in(&app, typed, "salah salah salah", &code_at(T0), &client).await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY, "{typed}");
    }
    let logged: Vec<String> = admin_log(&db)
        .into_iter()
        .filter(|(_, action, _, _)| action == "gagal_masuk")
        .map(|(_, _, subject, _)| subject)
        .collect();
    assert_eq!(
        logged,
        [
            "(invalid)",
            "(invalid)",
            "(invalid)",
            "(invalid)",
            "owner",
            "tamu.2"
        ]
    );
}
