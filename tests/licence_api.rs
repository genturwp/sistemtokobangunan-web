//! The licence API: `POST /api/lisensi/aktivasi` and `POST /api/lisensi/status` (ADR-0104,
//! ADR-0105; plan 27 Task 6, rulings L11–L13, Z15, Z18, Z21), and the status of a PC whose key
//! was unblocked (ADR-0108; plan 29 Task 3).
//!
//! Each test drives the router with [`TestSigner`] and a clock it moves itself, and opens every
//! licence and notice it gets with the test public key, as the app would.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use stb_licence::{
    LicenceEdition, LicenceKey, LicencePayload, NoticeKind, NoticePayload, Opened, PartKind,
    PublicKeyEntry, fingerprint_part, open, public_key,
};
use stb_web::admin_cli;
use stb_web::config::Config;
use stb_web::db::Db;
use stb_web::licence::{NewKey, repo};
use stb_web::signer::{
    self, Clock, Signer, SignerError, SigningService, SocketSigner, SystemClock, TestSigner,
};
use stb_web::web::licence_api::{LicenceApi, SIGNS_PER_KEY};
use stb_web::web::{AppState, Limits, router};
use time::macros::{date, datetime};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

/// The test seed. Never a production key.
const SEED: [u8; 32] = [7; 32];

/// Day 0 of the tests.
const T0: OffsetDateTime = datetime!(2027-01-04 02:00:00 UTC);

/// The client address the tests send as Caddy's `X-Forwarded-For` entry.
const CLIENT: &str = "203.0.113.7";

const ACTIVATE: &str = "/api/lisensi/aktivasi";
const STATUS: &str = "/api/lisensi/status";

/// A clock the test moves: UTC for the payloads and rows, an instant for the rate limit.
struct TestClock(Mutex<(OffsetDateTime, Instant)>);

impl TestClock {
    fn new() -> Arc<TestClock> {
        Arc::new(TestClock(Mutex::new((T0, Instant::now()))))
    }

    fn advance(&self, by: Duration) {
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

fn config() -> Config {
    Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        database_path: PathBuf::from(":memory:"),
        base_url: "https://example.test".to_string(),
        whatsapp_number: "6281234567890".to_string(),
        contact_email: "kontak@example.test".to_string(),
        signer_socket: PathBuf::from("/nonexistent/stb-signer.sock"),
        licence_public_key: public_key(&SEED),
        releases_dir: PathBuf::from("/nonexistent/stb-web-releases"),
    }
}

/// A router over `db` and `clock` that signs with `signer`, with a fresh rate limit.
fn app(db: &Db, clock: &Arc<TestClock>, signer: Arc<dyn Signer>) -> Router {
    let clock: Arc<dyn Clock> = Arc::clone(clock) as Arc<dyn Clock>;
    router(AppState {
        config: Arc::new(config()),
        db: db.clone(),
        licence: LicenceApi::new(signer, clock.clone()),
        clock,
        limits: Arc::new(Limits::default()),
    })
}

/// The API over a database holding one Standard key.
struct Api {
    db: Db,
    clock: Arc<TestClock>,
    app: Router,
    key: LicenceKey,
    key_id: i64,
}

fn api() -> Api {
    let db = Db::open_in_memory().unwrap();
    let clock = TestClock::new();
    let key = LicenceKey::from_random([5; 12]);
    let key_id = repo::create_key(
        &db.lock_blocking(),
        &NewKey {
            key: key.clone(),
            buyer_name: Some("Budi".into()),
            whatsapp: Some("+6281234567890".into()),
            store_name: "TB Maju Jaya".into(),
            edition: LicenceEdition::Standard,
            update_until: date!(2028 - 01 - 04),
            note: None,
        },
        T0 - Duration::days(1),
    )
    .unwrap();
    let app = app(&db, &clock, Arc::new(TestSigner { seed: SEED }));
    Api {
        db,
        clock,
        app,
        key,
        key_id,
    }
}

impl Api {
    /// The same database and clock, signing with `signer`.
    fn with_signer(&self, signer: Arc<dyn Signer>) -> Router {
        app(&self.db, &self.clock, signer)
    }

    async fn activate(&self, fp: &[String; 2]) -> (StatusCode, Value) {
        let body = json!({"key": self.key.as_str(), "fp": fp, "app_version": "1.0.0"});
        send(&self.app, ACTIVATE, body.to_string(), Some(CLIENT)).await
    }

    async fn status(&self, act: i64, fp: &[String; 2]) -> (StatusCode, Value) {
        let body = json!({"key": self.key.as_str(), "act": act, "fp": fp, "app_version": "1.0.0"});
        send(&self.app, STATUS, body.to_string(), Some(CLIENT)).await
    }

    /// Activates `fp` and returns the opened licence, asserting it was given.
    async fn activated(&self, fp: &[String; 2]) -> LicencePayload {
        let (status, answer) = self.activate(fp).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["result"], "licence", "{answer}");
        open_licence(&answer["licence"])
    }

    /// `(counted moves, activations, active activations)` of the key.
    fn counts(&self) -> (i64, i64, i64) {
        self.db
            .lock_blocking()
            .query_row(
                "SELECT coalesce(sum(counted), 0), count(*), \
                 count(*) FILTER (WHERE revoked_at IS NULL) FROM activation WHERE key_id = ?1",
                [self.key_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    }
}

/// Sends `body` to `path`, with `client` as the `X-Forwarded-For` entry when given.
async fn send(app: &Router, path: &str, body: String, client: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some(client) = client {
        request = request.header("x-forwarded-for", client);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let answer = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, answer)
}

/// The two parts of the PC called `name`.
fn pc(name: &str) -> [String; 2] {
    [
        fingerprint_part(PartKind::MachineGuid, &format!("guid-{name}")),
        fingerprint_part(PartKind::VolumeSerial, &format!("vol-{name}")),
    ]
}

fn keys() -> [PublicKeyEntry; 1] {
    [PublicKeyEntry {
        kid: 1,
        key: public_key(&SEED),
    }]
}

fn open_licence(text: &Value) -> LicencePayload {
    match open(text.as_str().expect("a licence text"), &keys()) {
        Ok(Opened::Licence(licence)) => licence,
        other => panic!("not a licence: {other:?}"),
    }
}

fn open_notice(text: &Value) -> NoticePayload {
    match open(text.as_str().expect("a notice text"), &keys()) {
        Ok(Opened::Notice(notice)) => notice,
        other => panic!("not a notice: {other:?}"),
    }
}

fn act(licence: &LicencePayload) -> i64 {
    i64::try_from(licence.act).unwrap()
}

fn error(code: &str) -> Value {
    json!({"result": "error", "code": code})
}

#[tokio::test]
async fn activation_returns_a_licence_the_app_can_open() {
    let api = api();
    let licence = api.activated(&pc("one")).await;

    let edition = LicenceEdition::Standard;
    assert_eq!(licence.v, 1);
    assert_eq!(licence.kid, 1);
    assert_eq!(licence.key, api.key.as_str());
    assert_eq!(licence.store, "TB Maju Jaya");
    assert_eq!(licence.edition, edition);
    assert!(
        licence
            .flags
            .iter()
            .map(String::as_str)
            .eq(edition.standard_flags().iter().copied())
    );
    assert_eq!(licence.max_users, edition.max_users());
    assert_eq!(licence.devices, edition.devices());
    assert_eq!(licence.issued, T0);
    assert_eq!(licence.update_until, date!(2028 - 01 - 04));
    assert_eq!(licence.fp, pc("one"));
    assert!(licence.act > 0);

    let activation = repo::find_activation(&api.db.lock_blocking(), act(&licence))
        .unwrap()
        .unwrap();
    assert_eq!(activation.key_id, api.key_id);
    assert_eq!(activation.signed_at, Some(T0));
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn the_key_may_be_typed_loosely_and_a_part_may_be_unread() {
    let api = api();
    let typed = api.key.as_str().to_lowercase().replace('-', " ");
    let fp = [pc("one")[0].clone(), String::new()];
    let body = json!({"key": typed, "fp": fp, "app_version": "1.0.0"});
    let (status, answer) = send(&api.app, ACTIVATE, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let licence = open_licence(&answer["licence"]);
    assert_eq!(licence.key, api.key.as_str());
    assert_eq!(licence.fp, fp);
}

#[tokio::test]
async fn same_pc_twice_keeps_one_activation() {
    let api = api();
    let first = api.activated(&pc("one")).await;
    api.clock.advance(Duration::days(3));
    let again = api.activated(&pc("one")).await;
    assert_eq!(again.act, first.act);
    assert_eq!(again.issued, T0 + Duration::days(3));

    // One part changed is still the same PC (ADR-0105 §2): signed again with its current parts.
    let changed = [pc("one")[0].clone(), pc("two")[1].clone()];
    let refreshed = api.activated(&changed).await;
    assert_eq!(refreshed.act, first.act);
    assert_eq!(refreshed.fp, changed);
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn an_unread_part_keeps_the_stored_one_in_the_licence() {
    let api = api();
    let first = api.activated(&pc("one")).await;
    let licence = api.activated(&[pc("one")[0].clone(), String::new()]).await;
    assert_eq!(licence.act, first.act);
    assert_eq!(licence.fp, pc("one"), "ruling Z18");
}

#[tokio::test]
async fn move_revokes_and_status_of_the_old_pc_gets_a_moved_notice_for_its_act() {
    let api = api();
    let old = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(10));
    let new = act(&api.activated(&pc("two")).await);
    assert_ne!(new, old);
    assert_eq!(api.counts(), (1, 2, 1));

    api.clock.advance(Duration::days(1));
    let (status, answer) = api.status(old, &pc("one")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"], "moved", "{answer}");
    let notice = open_notice(&answer["notice"]);
    assert_eq!(notice.kind, NoticeKind::Moved);
    assert_eq!(notice.key, api.key.as_str());
    assert_eq!(notice.act, u64::try_from(old).unwrap());
    assert_eq!(
        notice.at,
        T0 + Duration::days(10),
        "the time it was revoked"
    );

    let (status, answer) = api.status(new, &pc("two")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, json!({"result": "active"}));
    // Status records, revokes and counts nothing.
    assert_eq!(api.counts(), (1, 2, 1));
}

#[tokio::test]
async fn old_act_after_moving_back_gets_moved_but_the_new_act_is_active() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(1));
    let second = act(&api.activated(&pc("two")).await);
    api.clock.advance(Duration::days(1));
    let back = act(&api.activated(&pc("one")).await);
    assert!(first != back && second != back);

    let (_, answer) = api.status(first, &pc("one")).await;
    assert_eq!(answer["result"], "moved", "{answer}");
    let notice = open_notice(&answer["notice"]);
    assert_eq!(notice.act, u64::try_from(first).unwrap());
    assert_eq!(notice.at, T0 + Duration::days(1));

    let (_, answer) = api.status(second, &pc("two")).await;
    assert_eq!(answer["result"], "moved", "{answer}");
    assert_eq!(
        open_notice(&answer["notice"]).act,
        u64::try_from(second).unwrap()
    );

    let (status, answer) = api.status(back, &pc("one")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, json!({"result": "active"}));
}

#[tokio::test]
async fn changed_edition_brings_a_new_licence_on_status() {
    let api = api();
    let first = api.activated(&pc("one")).await;
    api.clock.advance(Duration::days(30));
    repo::change_key(
        &api.db.lock_blocking(),
        api.key_id,
        Some(LicenceEdition::Pro),
        Some(date!(2029 - 01 - 04)),
        T0 + Duration::days(30),
    )
    .unwrap();
    api.clock.advance(Duration::days(1));

    let (status, answer) = api.status(act(&first), &pc("one")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"], "active", "{answer}");
    let licence = open_licence(&answer["licence"]);
    assert_eq!(licence.act, first.act);
    assert_eq!(licence.edition, LicenceEdition::Pro);
    assert!(
        licence
            .flags
            .iter()
            .map(String::as_str)
            .eq(LicenceEdition::Pro.standard_flags().iter().copied())
    );
    assert_eq!(licence.max_users, 15);
    assert_eq!(licence.devices, 5);
    assert_eq!(licence.update_until, date!(2029 - 01 - 04));
    assert_eq!(licence.issued, T0 + Duration::days(31));
    assert_eq!(licence.fp, pc("one"));

    // Signed once: the next day's check is plain `active`.
    api.clock.advance(Duration::days(1));
    let (_, answer) = api.status(act(&first), &pc("one")).await;
    assert_eq!(answer, json!({"result": "active"}));
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn one_part_changed_brings_a_new_licence_with_both_parts() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(2));

    // A part the PC could not read this time is no change (ruling Z18).
    let (_, answer) = api
        .status(first, &[pc("one")[0].clone(), String::new()])
        .await;
    assert_eq!(answer, json!({"result": "active"}));

    let changed = [pc("one")[0].clone(), pc("new-disk")[1].clone()];
    let (status, answer) = api.status(first, &changed).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"], "active", "{answer}");
    let licence = open_licence(&answer["licence"]);
    assert_eq!(act(&licence), first);
    assert_eq!(licence.fp, changed);
    assert_eq!(licence.issued, T0 + Duration::days(2));

    let (_, answer) = api.status(first, &changed).await;
    assert_eq!(answer, json!({"result": "active"}));
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn a_refresh_with_an_unread_part_keeps_the_stored_part() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(1));
    repo::change_key(
        &api.db.lock_blocking(),
        api.key_id,
        None,
        Some(date!(2029 - 01 - 04)),
        T0 + Duration::days(1),
    )
    .unwrap();
    api.clock.advance(Duration::days(1));

    let (_, answer) = api
        .status(first, &[String::new(), pc("one")[1].clone()])
        .await;
    assert_eq!(answer["result"], "active", "{answer}");
    let licence = open_licence(&answer["licence"]);
    assert_eq!(licence.update_until, date!(2029 - 01 - 04));
    assert_eq!(
        licence.fp,
        pc("one"),
        "ruling Z18: the known part A is kept"
    );
    let stored = repo::find_activation(&api.db.lock_blocking(), first)
        .unwrap()
        .unwrap();
    assert_eq!(stored.fp, licence.fp);
}

#[tokio::test]
async fn a_pc_whose_parts_all_changed_gets_active_and_nothing_is_recorded() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    let (status, answer) = api.status(first, &pc("clone")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, json!({"result": "active"}));
    let stored = repo::find_activation(&api.db.lock_blocking(), first)
        .unwrap()
        .unwrap();
    assert_eq!(stored.fp, pc("one"));
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn blocked_key_gets_a_blocked_notice() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(5));
    repo::block_key(&api.db.lock_blocking(), api.key_id, T0 + Duration::days(5)).unwrap();
    api.clock.advance(Duration::days(1));

    let (status, answer) = api.status(first, &pc("one")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"], "blocked", "{answer}");
    let notice = open_notice(&answer["notice"]);
    assert_eq!(notice.kind, NoticeKind::Blocked);
    assert_eq!(notice.key, api.key.as_str());
    assert_eq!(notice.act, u64::try_from(first).unwrap());
    assert_eq!(notice.at, T0 + Duration::days(5));

    let (status, answer) = api.activate(&pc("one")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, error("blocked"));
    let (_, answer) = api.activate(&pc("two")).await;
    assert_eq!(answer, error("blocked"));
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn unknown_key() {
    let api = api();
    let other = LicenceKey::from_random([9; 12]);
    let body = json!({"key": other.as_str(), "fp": pc("one"), "app_version": "1.0.0"});
    let (status, answer) = send(&api.app, ACTIVATE, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, error("unknown_key"));

    let body = json!({"key": other.as_str(), "act": 1, "fp": pc("one"), "app_version": "1.0"});
    let (status, answer) = send(&api.app, STATUS, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, error("unknown_key"));
    assert_eq!(api.counts(), (0, 0, 0));
}

#[tokio::test]
async fn malformed_json_is_bad_request() {
    let api = api();
    let key = api.key.as_str();
    let mut bad_check = key.to_owned();
    let last = if bad_check.ends_with('0') { "1" } else { "0" };
    bad_check.replace_range(bad_check.len() - 1.., last);
    let one = pc("one");
    let cases = [
        (ACTIVATE, "not json".to_owned()),
        (ACTIVATE, "[]".to_owned()),
        (
            ACTIVATE,
            json!({"key": key, "fp": one, "app_version": "1", "store": "x"}).to_string(),
        ),
        (ACTIVATE, json!({"key": key, "fp": one}).to_string()),
        (
            ACTIVATE,
            json!({"key": key, "fp": [one[0]], "app_version": "1"}).to_string(),
        ),
        (
            ACTIVATE,
            json!({"key": bad_check, "fp": one, "app_version": "1"}).to_string(),
        ),
        (
            ACTIVATE,
            json!({"key": "STB-123", "fp": one, "app_version": "1"}).to_string(),
        ),
        (
            ACTIVATE,
            json!({"key": key, "fp": [one[0], "00000000"], "app_version": "1"}).to_string(),
        ),
        (
            ACTIVATE,
            json!({"key": key, "fp": [one[0].to_lowercase(), ""], "app_version": "1"}).to_string(),
        ),
        (
            ACTIVATE,
            json!({"key": key, "act": 1, "fp": one, "app_version": "1"}).to_string(),
        ),
        (
            STATUS,
            json!({"key": key, "fp": one, "app_version": "1"}).to_string(),
        ),
        (
            STATUS,
            json!({"key": key, "act": "1", "fp": one, "app_version": "1"}).to_string(),
        ),
        (
            STATUS,
            json!({"key": key, "act": u64::MAX, "fp": one, "app_version": "1"}).to_string(),
        ),
        (
            ACTIVATE,
            format!(
                r#"{{"key":"{key}","fp":["{}","{}"],"app_version":"{}"}}"#,
                one[0],
                one[1],
                "9".repeat(4096)
            ),
        ),
    ];
    for (path, body) in cases {
        let (status, answer) = send(&api.app, path, body.clone(), None).await;
        assert_eq!(status, StatusCode::OK, "{path} {body}");
        assert_eq!(answer, error("bad_request"), "{path} {body}");
    }

    // Both parts unread: the PC cannot be recognised (ADR-0102 §3).
    let body = json!({"key": key, "fp": ["", ""], "app_version": "1"});
    let (_, answer) = send(&api.app, ACTIVATE, body.to_string(), None).await;
    assert_eq!(answer, error("unreadable_pc"));

    // An `act` that is not the key's, or does not exist.
    let first = act(&api.activated(&one).await);
    let other_key = repo::create_key(
        &api.db.lock_blocking(),
        &NewKey {
            key: LicenceKey::from_random([6; 12]),
            buyer_name: None,
            whatsapp: None,
            store_name: "TB Lain".into(),
            edition: LicenceEdition::Lite,
            update_until: date!(2028 - 01 - 04),
            note: None,
        },
        T0,
    )
    .unwrap();
    let body = json!({"key": LicenceKey::from_random([6; 12]).as_str(), "act": first,
                      "fp": one, "app_version": "1"});
    let (_, answer) = send(&api.app, STATUS, body.to_string(), None).await;
    assert_eq!(answer, error("bad_request"), "another key's act");
    let (_, answer) = api.status(first + 100, &one).await;
    assert_eq!(answer, error("bad_request"), "no such act");
    let (_, answer) = api.status(0, &one).await;
    assert_eq!(answer, error("bad_request"), "act 0");
    assert!(other_key > 0);
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn limit_reached_after_three_moves() {
    let api = api();
    api.activated(&pc("one")).await;
    for (day, name) in [(10, "two"), (20, "three"), (30, "four")] {
        api.clock.advance(Duration::days(10));
        let licence = api.activated(&pc(name)).await;
        assert_eq!(licence.issued, T0 + Duration::days(day));
    }
    assert_eq!(api.counts(), (3, 4, 1));

    let (status, answer) = api.activate(&pc("five")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, error("limit_reached"));
    assert_eq!(api.counts(), (3, 4, 1), "a refused move writes nothing");

    // The current PC is still served.
    api.activated(&pc("four")).await;

    // More than 365 days after the first counted move (day 10), one place is free again.
    api.clock.advance(Duration::days(345));
    let (_, answer) = api.activate(&pc("five")).await;
    assert_eq!(
        answer,
        error("limit_reached"),
        "day 375: the day-10 move still counts"
    );
    api.clock.advance(Duration::days(1));
    let licence = api.activated(&pc("five")).await;
    assert_eq!(licence.issued, T0 + Duration::days(376));
    assert_eq!(api.counts(), (4, 5, 1));
}

/// A signer that cannot be reached: nothing listens at the path.
fn unreachable_signer() -> Arc<dyn Signer> {
    Arc::new(SocketSigner::new("/nonexistent/stb-signer.sock"))
}

#[tokio::test]
async fn signer_down_is_503_busy() {
    let api = api();
    let down = api.with_signer(unreachable_signer());
    let body = json!({"key": api.key.as_str(), "fp": pc("one"), "app_version": "1.0.0"});
    let (status, answer) = send(&down, ACTIVATE, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, error("busy"));
    // The activation is committed; the PC's retry is the same PC and counts nothing.
    assert_eq!(api.counts(), (0, 1, 1));
    let first = api.activated(&pc("one")).await;
    assert_eq!(api.counts(), (0, 1, 1));

    // A notice that cannot be signed is busy too.
    api.activated(&pc("two")).await;
    let body = json!({"key": api.key.as_str(), "act": first.act, "fp": pc("one"),
                      "app_version": "1.0.0"});
    let (status, answer) = send(&down, STATUS, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, error("busy"));
}

#[tokio::test]
async fn a_refresh_the_signer_could_not_sign_is_given_on_the_next_check() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(1));
    let changed = [pc("one")[0].clone(), pc("new-disk")[1].clone()];

    let down = api.with_signer(unreachable_signer());
    let body = json!({"key": api.key.as_str(), "act": first, "fp": changed,
                      "app_version": "1.0.0"});
    let (status, answer) = send(&down, STATUS, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, error("busy"));
    let stored = repo::find_activation(&api.db.lock_blocking(), first)
        .unwrap()
        .unwrap();
    assert_eq!(stored.fp, pc("one"), "nothing marked signed");

    api.clock.advance(Duration::days(1));
    let (_, answer) = api.status(first, &changed).await;
    assert_eq!(answer["result"], "active", "{answer}");
    assert_eq!(open_licence(&answer["licence"]).fp, changed);
}

/// A signer the test switches between [`DOWN`] (cannot be reached), [`WRONG`] (signs with
/// another seed, so nothing opens with the public key) and [`UP`]; it counts what it is asked.
struct SwitchSigner {
    mode: AtomicU8,
    asked: AtomicUsize,
}

const DOWN: u8 = 0;
const WRONG: u8 = 1;
const UP: u8 = 2;

impl SwitchSigner {
    fn new(mode: u8) -> Arc<SwitchSigner> {
        Arc::new(SwitchSigner {
            mode: AtomicU8::new(mode),
            asked: AtomicUsize::new(0),
        })
    }

    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl Signer for SwitchSigner {
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match self.mode.load(Ordering::SeqCst) {
            DOWN => Err(SignerError::Unavailable(std::io::Error::other("down"))),
            WRONG => TestSigner { seed: [8; 32] }.sign(payload),
            _ => TestSigner { seed: SEED }.sign(payload),
        }
    }
}

/// The activation request of `api`'s key from the PC `fp`.
fn activation_body(api: &Api, fp: &[String; 2]) -> String {
    json!({"key": api.key.as_str(), "fp": fp, "app_version": "1.0.0"}).to_string()
}

/// The `act` of the key's only activation.
fn only_act(api: &Api) -> i64 {
    api.db
        .lock_blocking()
        .query_row(
            "SELECT act FROM activation WHERE key_id = ?1",
            [api.key_id],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn a_signature_that_does_not_open_with_the_public_key_is_busy() {
    let api = api();
    let switch = SwitchSigner::new(WRONG);
    let app = api.with_signer(Arc::clone(&switch) as Arc<dyn Signer>);
    let body = activation_body(&api, &pc("one"));
    let (status, answer) = send(&app, ACTIVATE, body.clone(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, error("busy"));

    // Left behind: the activation, committed before signing, active and not counted.
    assert_eq!(api.counts(), (0, 1, 1));
    let act = only_act(&api);
    let stored = repo::find_activation(&api.db.lock_blocking(), act)
        .unwrap()
        .unwrap();
    assert_eq!(stored.fp, pc("one"));
    assert_eq!(stored.revoked_at, None);

    // With the right signer the retry is the same PC: the same act, nothing more counted.
    switch.set(UP);
    let (status, answer) = send(&app, ACTIVATE, body.clone(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(act_of(&answer), act);
    assert_eq!(api.counts(), (0, 1, 1));

    // The wrong signature was still a signature: it used one of the key's six (ruling Z24).
    for i in 0..4 {
        let (status, answer) = send(&app, ACTIVATE, body.clone(), Some(CLIENT)).await;
        assert_eq!(status, StatusCode::OK, "answer {i}: {answer}");
    }
    let (status, answer) = send(&app, ACTIVATE, body, Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, error("busy"));
    assert_eq!(switch.asked(), 6);
}

fn act_of(answer: &Value) -> i64 {
    act(&open_licence(&answer["licence"]))
}

#[tokio::test]
async fn a_move_at_the_keys_cap_is_busy_and_commits_nothing() {
    let api = api();
    let switch = SwitchSigner::new(UP);
    let app = api.with_signer(Arc::clone(&switch) as Arc<dyn Signer>);
    let one = activation_body(&api, &pc("one"));
    for i in 0..SIGNS_PER_KEY {
        let (status, answer) = send(&app, ACTIVATE, one.clone(), Some(CLIENT)).await;
        assert_eq!(status, StatusCode::OK, "answer {i}: {answer}");
        api.clock.advance(Duration::minutes(1));
    }
    let first = only_act(&api);

    // Ruling Z24: the cap is checked before the move is committed.
    let two = activation_body(&api, &pc("two"));
    let (status, answer) = send(&app, ACTIVATE, two.clone(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, error("busy"));
    assert_eq!(api.counts(), (0, 1, 1), "nothing recorded, no move counted");
    let stored = repo::find_activation(&api.db.lock_blocking(), first)
        .unwrap()
        .unwrap();
    assert_eq!(stored.revoked_at, None, "the old PC keeps its licence");
    assert_eq!(switch.asked(), SIGNS_PER_KEY, "the signer was not asked");

    // An hour after the first signed answer, the move goes through.
    api.clock.advance(Duration::minutes(55));
    let (status, answer) = send(&app, ACTIVATE, two, Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(open_licence(&answer["licence"]).fp, pc("two"));
    assert_eq!(api.counts(), (1, 2, 1));
}

#[tokio::test]
async fn signer_failures_do_not_use_the_keys_count() {
    let api = api();
    let switch = SwitchSigner::new(DOWN);
    let app = api.with_signer(Arc::clone(&switch) as Arc<dyn Signer>);
    let body = activation_body(&api, &pc("one"));
    for i in 0..SIGNS_PER_KEY {
        let (status, answer) = send(&app, ACTIVATE, body.clone(), Some(CLIENT)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "attempt {i}");
        assert_eq!(answer, error("busy"));
        api.clock.advance(Duration::minutes(1));
    }
    assert_eq!(switch.asked(), SIGNS_PER_KEY);

    // The signer is back: the next request signs, within the same hour.
    switch.set(UP);
    let (status, answer) = send(&app, ACTIVATE, body, Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"], "licence");
    assert_eq!(api.counts(), (0, 1, 1));
}

/// Signs with the test seed after a pause, so concurrent requests are all signing at once; counts
/// what it is asked.
struct SlowSigner(AtomicUsize);

impl Signer for SlowSigner {
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(200));
        TestSigner { seed: SEED }.sign(payload)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_activations_of_one_key_get_at_most_six_signatures() {
    // Ruling Z28: the place is taken and counted under one lock before signing, so a burst
    // cannot pass the count while the first signatures are still on their way.
    let api = api();
    let slow = Arc::new(SlowSigner(AtomicUsize::new(0)));
    let app = api.with_signer(Arc::clone(&slow) as Arc<dyn Signer>);
    let body = activation_body(&api, &pc("one"));

    let tasks: Vec<_> = (0..12)
        .map(|i| {
            let (app, body) = (app.clone(), body.clone());
            tokio::spawn(async move {
                let client = format!("198.51.100.{i}");
                send(&app, ACTIVATE, body, Some(&client)).await
            })
        })
        .collect();
    let (mut signed, mut busy) = (0, 0);
    for task in tasks {
        let (status, answer) = task.await.unwrap();
        match status {
            StatusCode::OK => {
                assert_eq!(answer["result"], "licence", "{answer}");
                signed += 1;
            }
            StatusCode::SERVICE_UNAVAILABLE => {
                assert_eq!(answer, error("busy"));
                busy += 1;
            }
            other => panic!("{other}: {answer}"),
        }
    }

    assert_eq!((signed, busy), (SIGNS_PER_KEY, 12 - SIGNS_PER_KEY));
    assert_eq!(slow.0.load(Ordering::SeqCst), SIGNS_PER_KEY);
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn a_move_refused_by_the_limit_gives_its_place_back() {
    let api = api();
    let switch = SwitchSigner::new(UP);
    let app = api.with_signer(Arc::clone(&switch) as Arc<dyn Signer>);
    // Three counted moves over 30 days; then, within one hour, refused moves.
    send(
        &app,
        ACTIVATE,
        activation_body(&api, &pc("one")),
        Some(CLIENT),
    )
    .await;
    for name in ["two", "three", "four"] {
        api.clock.advance(Duration::days(10));
        let (status, answer) = send(
            &app,
            ACTIVATE,
            activation_body(&api, &pc(name)),
            Some(CLIENT),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    api.clock.advance(Duration::days(1));
    for i in 0..SIGNS_PER_KEY {
        let (_, answer) = send(
            &app,
            ACTIVATE,
            activation_body(&api, &pc("five")),
            Some(CLIENT),
        )
        .await;
        assert_eq!(answer, error("limit_reached"), "attempt {i}");
    }

    // The refusals took no place: the current PC still gets its six signed answers.
    let four = activation_body(&api, &pc("four"));
    for i in 0..SIGNS_PER_KEY {
        let (status, answer) = send(&app, ACTIVATE, four.clone(), Some(CLIENT)).await;
        assert_eq!(status, StatusCode::OK, "answer {i}: {answer}");
    }
    let (status, _) = send(&app, ACTIVATE, four, Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn the_api_signs_through_a_real_signer_on_its_socket() {
    // Router -> SocketSigner -> SigningService on a socket -> verification -> the answer, which
    // opens with the crate as the app opens it: the wire format between the two halves.
    let api = api();
    let dir = tempfile::Builder::new()
        .prefix("sg")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = dir.path().join("s");
    let log = dir.path().join("log");
    let service = Arc::new(SigningService::new(SEED, 1, &log, Arc::new(SystemClock)).unwrap());
    let listener = signer::bind(&socket).unwrap();
    std::thread::spawn(move || signer::serve(listener, service));
    let app = api.with_signer(Arc::new(SocketSigner::new(&socket)));

    let (status, answer) = send(
        &app,
        ACTIVATE,
        activation_body(&api, &pc("one")),
        Some(CLIENT),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let licence = open_licence(&answer["licence"]);
    assert_eq!(licence.key, api.key.as_str());
    assert_eq!(licence.store, "TB Maju Jaya");
    assert_eq!(licence.fp, pc("one"));

    // A move, then the old PC's check: a moved notice signed through the socket.
    api.clock.advance(Duration::days(1));
    let (status, answer) = send(
        &app,
        ACTIVATE,
        activation_body(&api, &pc("two")),
        Some(CLIENT),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let status_body = json!({"key": api.key.as_str(), "act": licence.act, "fp": pc("one"),
                             "app_version": "1.0.0"});
    let (status, answer) = send(&app, STATUS, status_body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let notice = open_notice(&answer["notice"]);
    assert_eq!(notice.kind, NoticeKind::Moved);
    assert_eq!(notice.act, licence.act);

    // The signer logged the three signatures.
    let logged = std::fs::read_to_string(&log).unwrap();
    assert_eq!(logged.lines().count(), 3, "{logged}");
    assert!(logged.lines().all(|line| line.contains(api.key.as_str())));
}

#[tokio::test]
async fn twenty_first_request_in_ten_minutes_is_429() {
    let api = api();
    // An unknown key: answered 200 without signing, so only the rate limit is in play.
    let unknown = LicenceKey::from_random([9; 12]);
    let body = || json!({"key": unknown.as_str(), "fp": pc("one"), "app_version": "1"});
    for i in 0..20 {
        let (status, _) = send(&api.app, ACTIVATE, body().to_string(), Some(CLIENT)).await;
        assert_eq!(status, StatusCode::OK, "request {i}");
        api.clock.advance(Duration::seconds(20));
    }
    // Status and activation share the limit; a refused request is not answered.
    let (status, answer) = api.status(1, &pc("one")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer, error("busy"));
    // Caddy appends the client last: an entry the client wrote itself does not count.
    let spoofed = format!("198.51.100.1, {CLIENT}");
    let (status, _) = send(&api.app, ACTIVATE, body().to_string(), Some(&spoofed)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _) = send(&api.app, ACTIVATE, body().to_string(), Some("198.51.100.1")).await;
    assert_eq!(status, StatusCode::OK, "another client");

    // Ten minutes after the first request, one place is free.
    api.clock.advance(Duration::seconds(200));
    let (status, _) = send(&api.app, ACTIVATE, body().to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&api.app, ACTIVATE, body().to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Other routes are not limited.
    let response = api
        .app
        .clone()
        .oneshot(
            Request::get("/healthz")
                .header("x-forwarded-for", CLIENT)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn without_a_forwarded_address_the_peer_is_the_client() {
    let api = api();
    let peer: SocketAddr = "192.0.2.50:41234".parse().unwrap();
    let app = api.app.clone().layer(MockConnectInfo(peer));
    let unknown = LicenceKey::from_random([9; 12]);
    let body = json!({"key": unknown.as_str(), "fp": pc("one"), "app_version": "1"});
    for _ in 0..20 {
        let (status, _) = send(&app, ACTIVATE, body.to_string(), None).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _) = send(&app, ACTIVATE, body.to_string(), None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _) = send(&app, ACTIVATE, body.to_string(), Some("192.0.2.51")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_key_change_does_not_refresh_a_pc_matching_no_part() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(1));
    repo::change_key(
        &api.db.lock_blocking(),
        api.key_id,
        Some(LicenceEdition::Pro),
        None,
        T0 + Duration::days(1),
    )
    .unwrap();
    api.clock.advance(Duration::days(1));

    // Ruling Z22: a PC matching no stored part is not the same PC; nothing is signed or written.
    let (status, answer) = api.status(first, &pc("clone")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, json!({"result": "active"}));
    let stored = repo::find_activation(&api.db.lock_blocking(), first)
        .unwrap()
        .unwrap();
    assert_eq!(stored.fp, pc("one"));
    assert_eq!(stored.signed_at, Some(T0));

    // The store's own PC still gets its upgrade.
    let (_, answer) = api.status(first, &pc("one")).await;
    assert_eq!(answer["result"], "active", "{answer}");
    let licence = open_licence(&answer["licence"]);
    assert_eq!(licence.edition, LicenceEdition::Pro);
    assert_eq!(licence.fp, pc("one"));
    assert_eq!(api.counts(), (0, 1, 1));
}

#[tokio::test]
async fn a_change_in_the_same_second_as_the_signing_refreshes() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    // The owner's command lands in the second the licence was signed (ruling Z23).
    repo::change_key(
        &api.db.lock_blocking(),
        api.key_id,
        Some(LicenceEdition::Pro),
        None,
        T0,
    )
    .unwrap();
    api.clock.advance(Duration::days(1));
    let (_, answer) = api.status(first, &pc("one")).await;
    assert_eq!(answer["result"], "active", "{answer}");
    assert_eq!(
        open_licence(&answer["licence"]).edition,
        LicenceEdition::Pro
    );
    let (_, answer) = api.status(first, &pc("one")).await;
    assert_eq!(answer, json!({"result": "active"}), "signed once");
}

#[tokio::test]
async fn a_revoked_act_on_a_blocked_key_gets_moved() {
    let api = api();
    let old = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(1));
    let new = act(&api.activated(&pc("two")).await);
    api.clock.advance(Duration::days(1));
    repo::block_key(&api.db.lock_blocking(), api.key_id, T0 + Duration::days(2)).unwrap();

    let (_, answer) = api.status(old, &pc("one")).await;
    assert_eq!(answer["result"], "moved", "{answer}");
    let notice = open_notice(&answer["notice"]);
    assert_eq!(notice.kind, NoticeKind::Moved);
    assert_eq!(notice.at, T0 + Duration::days(1));

    let (_, answer) = api.status(new, &pc("two")).await;
    assert_eq!(answer["result"], "blocked", "{answer}");
}

/// Review Focus 5 of plan 29 (ADR-0108, ADR-0104): after `licence-unblock`, the blocked PC's
/// next status check brings a freshly signed licence for its own `act` and parts, issued after
/// the blocked notice it holds, so the app's lock lifts (a licence issued after the notice
/// wins); the check after that is plain `active`.
#[tokio::test]
async fn after_unblock_the_status_of_the_blocked_pc_brings_a_licence() {
    let api = api();
    let first = api.activated(&pc("one")).await;
    api.clock.advance(Duration::days(5));
    admin_cli::licence_block(&api.db, &api.key, api.clock.now_utc()).unwrap();
    api.clock.advance(Duration::days(1));
    let (_, answer) = api.status(act(&first), &pc("one")).await;
    assert_eq!(answer["result"], "blocked", "{answer}");
    let notice = open_notice(&answer["notice"]);

    api.clock.advance(Duration::days(2));
    admin_cli::licence_unblock(&api.db, &api.key, api.clock.now_utc()).unwrap();
    api.clock.advance(Duration::hours(3));

    let (status, answer) = api.status(act(&first), &pc("one")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"], "active", "{answer}");
    let licence = open_licence(&answer["licence"]);
    assert_eq!(licence.key, api.key.as_str());
    assert_eq!(licence.act, first.act);
    assert_eq!(licence.fp, pc("one"));
    assert_eq!(licence.edition, LicenceEdition::Standard);
    assert_eq!(licence.issued, T0 + Duration::days(8) + Duration::hours(3));
    assert!(licence.issued > notice.at, "{licence:?} {notice:?}");
    assert_eq!(notice.act, licence.act);

    // Signed once: the next day's check is plain `active`, and nothing was counted.
    api.clock.advance(Duration::days(1));
    let (_, answer) = api.status(act(&first), &pc("one")).await;
    assert_eq!(answer, json!({"result": "active"}));
    assert_eq!(api.counts(), (0, 1, 1));
}

/// Signs with the test seed, and while signing for the first time changes the key's edition,
/// as the owner's command could at that moment.
struct ChangingSigner {
    db: Db,
    key_id: i64,
    at: OffsetDateTime,
    calls: AtomicUsize,
}

impl Signer for ChangingSigner {
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            repo::change_key(
                &self.db.lock_blocking(),
                self.key_id,
                Some(LicenceEdition::Pro),
                None,
                self.at,
            )
            .unwrap();
        }
        TestSigner { seed: SEED }.sign(payload)
    }
}

#[tokio::test]
async fn a_change_while_signing_is_busy_and_given_on_the_next_check() {
    let api = api();
    let first = act(&api.activated(&pc("one")).await);
    api.clock.advance(Duration::days(1));
    let changed = [pc("one")[0].clone(), pc("new-disk")[1].clone()];
    let changing = api.with_signer(Arc::new(ChangingSigner {
        db: api.db.clone(),
        key_id: api.key_id,
        at: T0 + Duration::days(1),
        calls: AtomicUsize::new(0),
    }));

    let body = json!({"key": api.key.as_str(), "act": first, "fp": changed,
                      "app_version": "1.0.0"});
    let (status, answer) = send(&changing, STATUS, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, error("busy"));
    let stored = repo::find_activation(&api.db.lock_blocking(), first)
        .unwrap()
        .unwrap();
    assert_eq!(stored.fp, pc("one"), "nothing marked for the old state");
    assert_eq!(stored.signed_at, Some(T0));

    api.clock.advance(Duration::days(1));
    let (_, answer) = api.status(first, &changed).await;
    assert_eq!(answer["result"], "active", "{answer}");
    let licence = open_licence(&answer["licence"]);
    assert_eq!(licence.edition, LicenceEdition::Pro);
    assert_eq!(licence.fp, changed);
}

/// Counts the payloads it is asked to sign.
struct CountingSigner(AtomicUsize);

impl Signer for CountingSigner {
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        TestSigner { seed: SEED }.sign(payload)
    }
}

#[tokio::test]
async fn the_seventh_signed_answer_for_a_key_in_an_hour_is_busy() {
    let api = api();
    let counting = Arc::new(CountingSigner(AtomicUsize::new(0)));
    let app = api.with_signer(Arc::clone(&counting) as Arc<dyn Signer>);
    let body = json!({"key": api.key.as_str(), "fp": pc("one"), "app_version": "1"});
    assert_eq!(SIGNS_PER_KEY, 6);
    for i in 0..6 {
        let (status, answer) = send(&app, ACTIVATE, body.to_string(), Some(CLIENT)).await;
        assert_eq!(status, StatusCode::OK, "answer {i}: {answer}");
        api.clock.advance(Duration::minutes(5));
    }
    // The seventh within the hour: refused before the signer is asked.
    let (status, answer) = send(&app, ACTIVATE, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer, error("busy"));
    assert_eq!(
        counting.0.load(Ordering::SeqCst),
        6,
        "the signer was not asked"
    );

    // Another key is not held back.
    let other = LicenceKey::from_random([6; 12]);
    repo::create_key(
        &api.db.lock_blocking(),
        &NewKey {
            key: other.clone(),
            buyer_name: None,
            whatsapp: None,
            store_name: "TB Lain".into(),
            edition: LicenceEdition::Lite,
            update_until: date!(2028 - 01 - 04),
            note: None,
        },
        T0,
    )
    .unwrap();
    let other_body = json!({"key": other.as_str(), "fp": pc("other"), "app_version": "1"});
    let (status, answer) = send(&app, ACTIVATE, other_body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"], "licence");

    // An hour after the first signed answer, the key signs again.
    api.clock.advance(Duration::minutes(30));
    let (status, answer) = send(&app, ACTIVATE, body.to_string(), Some(CLIENT)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"], "licence");
}
