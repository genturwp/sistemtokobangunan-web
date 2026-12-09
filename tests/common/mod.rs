//! Helpers shared by the back-office integration tests (plan ruling W14).

#![allow(dead_code)] // Each test binary uses its own subset.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use stb_web::auth::{account, password, totp};
use stb_web::config::Config;
use stb_web::db::Db;
use stb_web::signer::{Clock, TestSigner};
use stb_web::web::licence_api::LicenceApi;
use stb_web::web::{AppState, Limits};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

/// The tests' starting time.
pub const T0: OffsetDateTime = datetime!(2026-12-09 03:00:00 UTC);

/// The test account.
pub const USERNAME: &str = "owner";
pub const PASSWORD: &str = "kata sandi yang panjang";
pub const SECRET: [u8; 20] = *b"12345678901234567890";

/// A clock the test moves: UTC for stored times and TOTP, an instant for the limits.
pub struct TestClock(Mutex<(OffsetDateTime, Instant)>);

impl TestClock {
    pub fn new() -> Arc<TestClock> {
        Arc::new(TestClock(Mutex::new((T0, Instant::now()))))
    }

    pub fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap();
        now.0 += by;
        now.1 += std::time::Duration::try_from(by).unwrap();
    }
}

impl Clock for TestClock {
    fn now_utc(&self) -> OffsetDateTime {
        self.0.lock().unwrap().0
    }

    fn now(&self) -> Instant {
        self.0.lock().unwrap().1
    }
}

/// The site's configuration in tests.
pub fn config() -> Config {
    Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        database_path: PathBuf::from(":memory:"),
        base_url: "https://example.test".to_string(),
        whatsapp_number: "6281234567890".to_string(),
        contact_email: "kontak@example.test".to_string(),
        signer_socket: PathBuf::from("/nonexistent/stb-signer.sock"),
        licence_public_key: [1; 32],
        releases_dir: PathBuf::from("/nonexistent/stb-web-releases"),
    }
}

/// The application state over `db` at `clock`'s time, with fresh limits and installers in
/// `releases_dir`.
pub fn test_state(db: Db, releases_dir: &Path, clock: Arc<TestClock>) -> AppState {
    AppState {
        config: Arc::new(Config {
            releases_dir: releases_dir.to_path_buf(),
            ..config()
        }),
        db,
        licence: LicenceApi::new(Arc::new(TestSigner { seed: [7; 32] }), clock.clone()),
        clock,
        limits: Arc::new(Limits::default()),
    }
}

/// A database with the test account; its last TOTP step is two steps before [`T0`], so a
/// code from `T0` onwards is accepted.
pub fn db_with_owner() -> Db {
    let db = Db::open_in_memory().unwrap();
    let phc = password::hash(PASSWORD).unwrap();
    let step = totp::step_of(T0.unix_timestamp()) - 2;
    account::create(&db.lock_blocking(), USERNAME, &phc, &SECRET, step, T0).unwrap();
    db
}

/// The code an authenticator app shows for [`SECRET`] at `at`.
pub fn code_at(at: OffsetDateTime) -> String {
    format!(
        "{:06}",
        totp::code_at(&SECRET, totp::step_of(at.unix_timestamp()))
    )
}

/// One answer: status, headers and body text.
pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }

    pub fn location(&self) -> Option<&str> {
        self.header("location")
    }
}

/// Sends `request` to `app`.
pub async fn send(app: &Router, request: Request<Body>) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        headers,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

/// One answer with its body as bytes (a download).
pub struct RawAnswer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl RawAnswer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

/// Sends `request` to `app` and keeps the body as bytes.
pub async fn send_raw(app: &Router, request: Request<Body>) -> RawAnswer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    RawAnswer {
        status,
        headers,
        body: body.to_vec(),
    }
}

/// `GET uri`, with the session cookie when given.
pub fn get(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, format!("stb_admin={cookie}"));
    }
    request.body(Body::empty()).unwrap()
}

/// `POST uri` with a form body (`field=value` pairs, already URL-encoded), from `client` as
/// Caddy's `X-Forwarded-For` entry, with the session cookie when given.
pub fn post(uri: &str, form: &str, client: &str, cookie: Option<&str>) -> Request<Body> {
    let mut request = Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-forwarded-for", client);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, format!("stb_admin={cookie}"));
    }
    request.body(Body::from(form.to_owned())).unwrap()
}

/// `value` URL-encoded for a form body.
pub fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The sign-in form body.
pub fn sign_in_form(username: &str, password: &str, code: &str) -> String {
    format!(
        "username={}&password={}&code={}",
        encode(username),
        encode(password),
        encode(code)
    )
}

/// The cookie value `Set-Cookie: stb_admin=<value>; …` carries.
pub fn set_cookie_value(answer: &Answer) -> Option<String> {
    let set_cookie = answer.header("set-cookie")?;
    let rest = set_cookie.strip_prefix("stb_admin=")?;
    Some(rest.split(';').next().unwrap().to_owned())
}

/// The `csrf` hidden field's value in an admin page.
pub fn csrf_in(body: &str) -> String {
    let marker = r#"name="csrf" value=""#;
    let start = body.find(marker).expect("a csrf field") + marker.len();
    body[start..start + 64].to_owned()
}

/// Signs the test account in with the code of the clock's current time, from `client`, and
/// returns the session cookie and the CSRF token of its pages.
pub async fn sign_in(app: &Router, clock: &TestClock, client: &str) -> (String, String) {
    let code = code_at(clock.now_utc());
    let answer = send(
        app,
        post(
            "/admin/masuk",
            &sign_in_form(USERNAME, PASSWORD, &code),
            client,
            None,
        ),
    )
    .await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    let cookie = set_cookie_value(&answer).expect("a session cookie");
    let page = send(app, get("/admin/prospek", Some(&cookie))).await;
    assert_eq!(page.status, StatusCode::OK);
    (cookie, csrf_in(&page.body))
}
