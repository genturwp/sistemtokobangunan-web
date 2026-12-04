//! The licence server commands (ADR-0105 §6; plan 27 Task 7): `licence-create`, `licence-show`,
//! `licence-change`, `licence-block`, `licence-unblock` (ADR-0108) and `licence-sign-request`.
//!
//! Most tests call the commands' functions against a temporary database and [`TestSigner`]; a
//! few run the real `stb-web` process, one of them against a real `stb-signer` service on a
//! socket.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use rusqlite::TransactionBehavior;
use stb_licence::{
    Fingerprint, LicenceEdition, LicenceError, LicenceKey, Opened, PartKind, PublicKeyEntry,
    RequestCode, base32, fingerprint_part, open, public_key,
};
use stb_web::admin_cli::{self, AdminError, KeyOptions, LicenceCommand};
use stb_web::db::Db;
use stb_web::licence::rules::Decision;
use stb_web::licence::{How, NewKey, repo};
use stb_web::signer::{self, Signer, SignerError, SigningService, SystemClock, TestSigner};
use tempfile::TempDir;
use time::macros::{date, datetime};
use time::{Duration, OffsetDateTime};

/// The test seed. Never a production key.
const SEED: [u8; 32] = [9; 32];

/// Day 0 of the tests: 2027-01-04 09:00 in Jakarta.
const T0: OffsetDateTime = datetime!(2027-01-04 02:00:00 UTC);

fn part(value: &str) -> String {
    fingerprint_part(PartKind::MachineGuid, value)
}

fn pc(name: &str) -> [String; 2] {
    [
        fingerprint_part(PartKind::MachineGuid, name),
        fingerprint_part(PartKind::VolumeSerial, name),
    ]
}

/// The request code of `key` on a PC with parts `fp` (`""` for an unread one).
fn request_code(key: &LicenceKey, fp: &[String; 2]) -> String {
    let fingerprint = Fingerprint {
        a: Some(fp[0].clone()).filter(|p| !p.is_empty()),
        b: Some(fp[1].clone()).filter(|p| !p.is_empty()),
    };
    RequestCode::new(key, &fingerprint).as_grouped()
}

fn keys() -> [PublicKeyEntry; 1] {
    [PublicKeyEntry {
        kid: 1,
        key: public_key(&SEED),
    }]
}

/// A short temporary directory (a Unix socket path must stay under about 100 bytes on macOS).
fn short_dir() -> TempDir {
    tempfile::Builder::new()
        .prefix("lc")
        .tempdir_in("/tmp")
        .unwrap()
}

fn options(store: &str) -> KeyOptions {
    KeyOptions {
        edition: LicenceEdition::Standard,
        store: store.to_owned(),
        buyer: Some("Budi".to_owned()),
        whatsapp: Some("0812-3456-7890".to_owned()),
        update_until: None,
    }
}

/// A database holding one Standard key, made with `licence-create` at `T0 - 30 days`.
struct Store {
    db: Db,
    key: LicenceKey,
    key_id: i64,
}

fn store() -> Store {
    let db = Db::open_in_memory().unwrap();
    let key = LicenceKey::from_random([3; 12]);
    let row = admin_cli::licence_create(
        &db,
        &options("TB Maju Jaya"),
        key.clone(),
        T0 - Duration::days(30),
    )
    .unwrap();
    Store {
        key_id: row.id,
        db,
        key,
    }
}

impl Store {
    /// An online activation of the key on `fp` at `at`, as the API makes it.
    fn activate_online(&self, fp: &[String; 2], at: OffsetDateTime) -> i64 {
        let mut conn = self.db.lock_blocking();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let activated = repo::activate(&tx, self.key_id, fp, How::Online, false, at).unwrap();
        tx.commit().unwrap();
        activated.act.unwrap()
    }

    fn activations(&self) -> Vec<stb_web::licence::ActivationRow> {
        repo::activations_of(&self.db.lock_blocking(), self.key_id).unwrap()
    }

    fn sign_request(
        &self,
        signer: &dyn Signer,
        fp: &[String; 2],
        out: &Path,
        force: bool,
        at: OffsetDateTime,
    ) -> Result<admin_cli::SignedRequest, AdminError> {
        admin_cli::licence_sign_request(
            &self.db,
            signer,
            &public_key(&SEED),
            &request_code(&self.key, fp),
            out,
            force,
            at,
        )
    }

    /// The first activation, then three counted moves (days 0, 100, 200), each on a new PC.
    fn at_the_limit(&self) {
        self.activate_online(&pc("first"), T0 - Duration::days(10));
        for (day, name) in [(0, "m1"), (100, "m2"), (200, "m3")] {
            self.activate_online(&pc(name), T0 + Duration::days(day));
        }
    }
}

// ---- licence-create -------------------------------------------------------------------------

#[test]
fn create_stores_the_key_with_update_until_twelve_months_ahead() {
    let db = Db::open_in_memory().unwrap();
    let key = LicenceKey::from_random([1; 12]);

    let row = admin_cli::licence_create(&db, &options("  TB Maju Jaya "), key.clone(), T0).unwrap();

    let stored = repo::find_key(&db.lock_blocking(), &key).unwrap().unwrap();
    assert_eq!(stored, row);
    assert_eq!(stored.store_name, "TB Maju Jaya");
    assert_eq!(stored.edition, LicenceEdition::Standard);
    assert_eq!(stored.buyer_name.as_deref(), Some("Budi"));
    assert_eq!(stored.whatsapp.as_deref(), Some("+6281234567890"));
    assert_eq!(stored.update_until, date!(2028 - 01 - 04));
    assert_eq!(stored.created_at, T0);
    assert_eq!((stored.changed_at, stored.blocked_at), (None, None));
}

#[test]
fn create_takes_an_explicit_update_until_and_no_buyer() {
    let db = Db::open_in_memory().unwrap();
    let key = LicenceKey::from_random([1; 12]);
    let options = KeyOptions {
        edition: LicenceEdition::Pro,
        store: "Uji".into(),
        buyer: None,
        whatsapp: None,
        update_until: Some(date!(2027 - 06 - 30)),
    };

    let row = admin_cli::licence_create(&db, &options, key, T0).unwrap();

    assert_eq!(row.edition, LicenceEdition::Pro);
    assert_eq!(row.update_until, date!(2027 - 06 - 30));
    assert_eq!((row.buyer_name, row.whatsapp), (None, None));
}

#[test]
fn default_update_until_is_twelve_months_after_today_in_jakarta() {
    // 18:00 UTC is already the next day in Jakarta (UTC+7).
    assert_eq!(
        admin_cli::default_update_until(datetime!(2026-12-01 18:00:00 UTC)),
        date!(2027 - 12 - 02)
    );
    assert_eq!(
        admin_cli::default_update_until(datetime!(2026-12-01 16:59:59 UTC)),
        date!(2027 - 12 - 01)
    );
    // A 29 February gives the last day of February a year later.
    assert_eq!(
        admin_cli::default_update_until(datetime!(2028-02-29 03:00:00 UTC)),
        date!(2029 - 02 - 28)
    );
}

#[test]
fn create_refuses_a_store_name_the_licence_could_not_carry() {
    let db = Db::open_in_memory().unwrap();
    let too_long = "a".repeat(101);
    for store in [
        "",
        "   ",
        "TB\nMaju",
        "TB\tMaju",
        "TB\u{7}",
        too_long.as_str(),
    ] {
        let result =
            admin_cli::licence_create(&db, &options(store), LicenceKey::from_random([2; 12]), T0);
        assert!(
            matches!(result, Err(AdminError::StoreName)),
            "for {store:?}: {result:?}"
        );
    }
    let count: i64 = db
        .lock_blocking()
        .query_row("SELECT count(*) FROM licence_key", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);

    // A hundred characters, accents included, is a name.
    let longest = "é".repeat(100);
    admin_cli::licence_create(
        &db,
        &options(&longest),
        LicenceKey::from_random([2; 12]),
        T0,
    )
    .unwrap();
}

#[test]
fn create_refuses_a_whatsapp_that_is_not_a_mobile_number() {
    let db = Db::open_in_memory().unwrap();
    let mut options = options("TB Maju");
    options.whatsapp = Some("021-555-1234".into());

    let result = admin_cli::licence_create(&db, &options, LicenceKey::from_random([2; 12]), T0);

    assert!(matches!(result, Err(AdminError::Whatsapp)), "{result:?}");
}

#[test]
fn new_licence_keys_are_random() {
    let a = admin_cli::new_licence_key().unwrap();
    let b = admin_cli::new_licence_key().unwrap();
    assert_ne!(a, b);
    assert_eq!(LicenceKey::parse(a.as_str()).unwrap(), a);
}

// ---- licence-show ---------------------------------------------------------------------------

#[test]
fn show_lists_the_key_its_activations_and_counted_moves() {
    let store = store();
    let first = store.activate_online(&[part("one"), String::new()], T0 - Duration::days(400));
    // A counted move more than 365 days ago no longer counts.
    store.activate_online(&pc("old"), T0 - Duration::days(380));
    let moved = store.activate_online(&pc("two"), T0 - Duration::days(10));

    let text = admin_cli::licence_show(&store.db, &store.key, T0).unwrap();

    for expected in [
        store.key.as_str(),
        "store         TB Maju Jaya",
        "buyer         Budi",
        "edition       standard",
        "update until  2027-12-05",
        "blocked       no",
        "changed       -",
        "counted moves in the last 365 days: 1 of 3",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    let line = |act: i64| {
        text.lines()
            .find(|line| line.trim_start().starts_with(&format!("act {act} ")))
            .unwrap_or_else(|| panic!("no line for act {act} in:\n{text}"))
            .to_owned()
    };
    let first_line = line(first);
    for expected in [
        "online",
        "not counted",
        "activated 2025-11-30T02:00:00Z",
        "revoked 2025-12-20T02:00:00Z",
        "signed 2025-11-30T02:00:00Z",
        &format!("parts {} -", part("one")),
    ] {
        assert!(
            first_line.contains(expected),
            "{expected:?} in {first_line}"
        );
    }
    let moved_line = line(moved);
    for expected in [
        " counted",
        "active",
        &format!("parts {} {}", pc("two")[0], pc("two")[1]),
    ] {
        assert!(
            moved_line.contains(expected),
            "{expected:?} in {moved_line}"
        );
    }
    assert!(!moved_line.contains("not counted"), "{moved_line}");
}

#[test]
fn show_of_a_key_never_activated_and_blocked() {
    let store = store();
    admin_cli::licence_block(&store.db, &store.key, T0).unwrap();

    let text = admin_cli::licence_show(&store.db, &store.key, T0).unwrap();

    assert!(
        text.contains("blocked       2027-01-04T02:00:00Z"),
        "{text}"
    );
    assert!(text.contains("activations: none"), "{text}");
    assert!(
        text.contains("counted moves in the last 365 days: 0 of 3"),
        "{text}"
    );
}

#[test]
fn commands_on_an_unknown_key_are_refused() {
    let db = Db::open_in_memory().unwrap();
    let key = LicenceKey::from_random([8; 12]);

    let show = admin_cli::licence_show(&db, &key, T0);
    let change = admin_cli::licence_change(&db, &key, Some(LicenceEdition::Pro), None, T0);
    let block = admin_cli::licence_block(&db, &key, T0);

    for result in [show.map(|_| ()), change.map(|_| ()), block.map(|_| ())] {
        assert!(
            matches!(&result, Err(AdminError::UnknownKey(text)) if text == key.as_str()),
            "{result:?}"
        );
    }
}

// ---- licence-change and licence-block ------------------------------------------------------

#[test]
fn change_sets_edition_update_until_and_changed_at() {
    let store = store();

    let row = admin_cli::licence_change(
        &store.db,
        &store.key,
        Some(LicenceEdition::Pro),
        Some(date!(2029 - 01 - 31)),
        T0,
    )
    .unwrap();

    assert_eq!(row.edition, LicenceEdition::Pro);
    assert_eq!(row.update_until, date!(2029 - 01 - 31));
    assert_eq!(row.changed_at, Some(T0));
    assert_eq!(
        repo::find_key(&store.db.lock_blocking(), &store.key)
            .unwrap()
            .unwrap(),
        row
    );

    // One of the two keeps the other.
    let later = T0 + Duration::days(1);
    let row = admin_cli::licence_change(
        &store.db,
        &store.key,
        None,
        Some(date!(2030 - 01 - 31)),
        later,
    )
    .unwrap();
    assert_eq!(row.edition, LicenceEdition::Pro);
    assert_eq!(row.update_until, date!(2030 - 01 - 31));
    assert_eq!(row.changed_at, Some(later));
}

#[test]
fn block_sets_blocked_at_and_keeps_the_first_time() {
    let store = store();

    let (row, newly) = admin_cli::licence_block(&store.db, &store.key, T0).unwrap();
    assert!(newly);
    assert_eq!(row.blocked_at, Some(T0));

    let (row, newly) =
        admin_cli::licence_block(&store.db, &store.key, T0 + Duration::days(1)).unwrap();
    assert!(!newly);
    assert_eq!(row.blocked_at, Some(T0));
}

// ---- licence-unblock (ADR-0108; plan 29 Task 3, ruling F4) ---------------------------------

/// The key as stored now.
fn stored(store: &Store) -> stb_web::licence::KeyRow {
    repo::find_key(&store.db.lock_blocking(), &store.key)
        .unwrap()
        .unwrap()
}

#[test]
fn unblock_clears_the_block_and_marks_the_key_changed() {
    let store = store();
    admin_cli::licence_change(
        &store.db,
        &store.key,
        Some(LicenceEdition::Pro),
        None,
        T0 - Duration::days(2),
    )
    .unwrap();
    admin_cli::licence_block(&store.db, &store.key, T0).unwrap();
    let blocked = stored(&store);

    // A time with a fraction of a second is stored to the second, like every other time.
    let at = T0 + Duration::days(1) + Duration::milliseconds(700);
    let (row, cleared) = admin_cli::licence_unblock(&store.db, &store.key, at).unwrap();

    assert_eq!(cleared, Some(T0), "the block it cleared");
    assert_eq!(row.blocked_at, None);
    assert_eq!(row.changed_at, Some(T0 + Duration::days(1)));
    assert_eq!(row, stored(&store));
    // Nothing else about the key changes.
    assert_eq!(
        stb_web::licence::KeyRow {
            blocked_at: blocked.blocked_at,
            changed_at: blocked.changed_at,
            ..row.clone()
        },
        blocked
    );

    // Blocked again later, it keeps the new block's time, not the cleared one.
    let (row, newly) =
        admin_cli::licence_block(&store.db, &store.key, T0 + Duration::days(3)).unwrap();
    assert!(newly);
    assert_eq!(row.blocked_at, Some(T0 + Duration::days(3)));
}

#[test]
fn unblock_of_a_key_not_blocked_changes_nothing() {
    let store = store();
    admin_cli::licence_change(&store.db, &store.key, None, Some(date!(2029 - 01 - 31)), T0)
        .unwrap();
    let before = stored(&store);

    let (row, cleared) =
        admin_cli::licence_unblock(&store.db, &store.key, T0 + Duration::days(1)).unwrap();

    assert_eq!(cleared, None);
    assert_eq!(row, before);
    assert_eq!(
        stored(&store),
        before,
        "changed_at stays {:?}",
        before.changed_at
    );

    // The repository refuses it too, so no caller can mark an unblocked key changed.
    let refused = repo::unblock_key(
        &store.db.lock_blocking(),
        store.key_id,
        T0 + Duration::days(1),
    );
    assert!(
        matches!(refused, Err(rusqlite::Error::QueryReturnedNoRows)),
        "{refused:?}"
    );
    assert_eq!(stored(&store), before);
}

#[test]
fn unblock_of_an_unknown_key_fails() {
    let store = store();
    admin_cli::licence_block(&store.db, &store.key, T0).unwrap();
    let other = LicenceKey::from_random([8; 12]);

    let result = admin_cli::licence_unblock(&store.db, &other, T0 + Duration::days(1));

    assert!(
        matches!(&result, Err(AdminError::UnknownKey(text)) if text == other.as_str()),
        "{result:?}"
    );
    assert_eq!(
        stored(&store).blocked_at,
        Some(T0),
        "the stored key is untouched"
    );
}

#[test]
fn licence_unblock_through_the_binary() {
    let dir = short_dir();
    let database = dir.path().join("stb.db");
    let db = Db::open(&database).unwrap();
    let key = LicenceKey::from_random([3; 12]);
    admin_cli::licence_create(&db, &options("Uji"), key.clone(), T0).unwrap();
    admin_cli::licence_block(&db, &key, T0).unwrap();
    drop(db);
    let vars = [("STB_DATABASE_PATH", database.as_path())];

    let output = run(&vars, &["licence-unblock", &key.as_str().to_lowercase()]);
    assert!(output.status.success(), "{output:?}");
    let stdout = text(&output.stdout);
    assert!(stdout.starts_with(key.as_str()), "{stdout}");
    assert!(stdout.contains("unblocked"), "{stdout}");
    assert!(
        stdout.contains("2027-01-04T02:00:00Z"),
        "the cleared block: {stdout}"
    );
    assert!(
        stdout.contains("its PC, if one is activated, gets a new licence"),
        "{stdout}"
    );
    assert!(stdout.contains("Perbarui lisensi"), "{stdout}");
    let row = repo::find_key(&Db::open(&database).unwrap().lock_blocking(), &key)
        .unwrap()
        .unwrap();
    assert_eq!(row.blocked_at, None);
    let changed_at = row.changed_at.expect("changed_at is set");

    // Again: not blocked, nothing changes, exit 0.
    let output = run(&vars, &["licence-unblock", key.as_str()]);
    assert!(output.status.success(), "{output:?}");
    let stdout = text(&output.stdout);
    assert!(stdout.contains("not blocked"), "{stdout}");
    assert!(stdout.contains("nothing changed"), "{stdout}");
    let row = repo::find_key(&Db::open(&database).unwrap().lock_blocking(), &key)
        .unwrap()
        .unwrap();
    assert_eq!(row.changed_at, Some(changed_at));

    // An unknown key: `error: …` with exit 1.
    let unknown = LicenceKey::from_random([4; 12]);
    let output = run(&vars, &["licence-unblock", unknown.as_str()]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(text(&output.stdout).is_empty(), "{output:?}");
    let stderr = text(&output.stderr);
    assert!(stderr.contains("error: no licence key"), "{stderr}");
}

// ---- licence-sign-request ------------------------------------------------------------------

#[test]
fn sign_request_file_opens_in_the_crate() {
    let store = store();
    let dir = short_dir();
    let out = dir.path().join("toko.lic");
    let fp = pc("kasir");

    let signed = store
        .sign_request(&TestSigner { seed: SEED }, &fp, &out, false, T0)
        .unwrap();

    let text = std::fs::read_to_string(&out).unwrap();
    let Opened::Licence(licence) = open(&text, &keys()).unwrap() else {
        panic!("not a licence: {text}");
    };
    assert_eq!(licence.key, store.key.as_str());
    assert_eq!(licence.store, "TB Maju Jaya");
    assert_eq!(licence.edition, LicenceEdition::Standard);
    assert_eq!(licence.fp, fp);
    assert_eq!(licence.issued, T0);
    assert_eq!(licence.update_until, date!(2027 - 12 - 05));
    assert_eq!(licence.act, u64::try_from(signed.act).unwrap());
    assert_eq!(signed.decision, Decision::First);
    assert_eq!(signed.how, How::RequestCode);
    let [activation] = store.activations().try_into().unwrap();
    assert_eq!(activation.act, signed.act);
    assert_eq!(activation.how, How::RequestCode);
    assert!(!activation.counted);
    assert_eq!(activation.signed_at, Some(T0));
    // The operator's file is private to the operator.
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & 0o077, 0, "mode {mode:o}");
}

#[test]
fn sign_request_respects_the_limit_without_force() {
    let store = store();
    store.at_the_limit();
    let dir = short_dir();
    let out = dir.path().join("baru.lic");
    let before = store.activations();

    let result = store.sign_request(
        &TestSigner { seed: SEED },
        &pc("new"),
        &out,
        false,
        T0 + Duration::days(300),
    );

    assert!(
        matches!(result, Err(AdminError::LimitReached { moves: 3 })),
        "{result:?}"
    );
    assert!(!out.exists());
    assert_eq!(store.activations(), before);
}

#[test]
fn sign_request_with_force_goes_beyond_the_limit_as_support() {
    let store = store();
    store.at_the_limit();
    let dir = short_dir();
    let out = dir.path().join("baru.lic");
    let at = T0 + Duration::days(300);

    let signed = store
        .sign_request(&TestSigner { seed: SEED }, &pc("new"), &out, true, at)
        .unwrap();

    assert_eq!(signed.how, How::Support);
    assert!(matches!(
        signed.decision,
        Decision::Move { revoke: Some(_) }
    ));
    let activations = store.activations();
    let newest = activations.last().unwrap();
    assert_eq!(
        (newest.act, newest.how, newest.counted),
        (signed.act, How::Support, true)
    );
    assert_eq!(
        activations
            .iter()
            .filter(|a| a.revoked_at.is_none())
            .count(),
        1
    );
    assert!(matches!(
        open(&std::fs::read_to_string(&out).unwrap(), &keys()),
        Ok(Opened::Licence(_))
    ));
}

#[test]
fn sign_request_with_force_within_the_limit_is_a_request_code() {
    let store = store();
    store.activate_online(&pc("first"), T0 - Duration::days(10));
    let dir = short_dir();
    let out = dir.path().join("pindah.lic");

    let signed = store
        .sign_request(&TestSigner { seed: SEED }, &pc("new"), &out, true, T0)
        .unwrap();

    assert_eq!(signed.how, How::RequestCode);
    let newest = store.activations().pop().unwrap();
    assert_eq!((newest.how, newest.counted), (How::RequestCode, true));
}

#[test]
fn sign_request_for_the_same_pc_counts_nothing() {
    let store = store();
    let act = store.activate_online(&pc("kasir"), T0 - Duration::days(10));
    let dir = short_dir();
    let out = dir.path().join("lagi.lic");
    // Part B changed (a new disk): still the same PC.
    let fp = [pc("kasir")[0].clone(), part("disk baru")];

    let signed = store
        .sign_request(&TestSigner { seed: SEED }, &fp, &out, false, T0)
        .unwrap();

    assert_eq!(
        (signed.act, signed.decision),
        (act, Decision::SamePc { act })
    );
    let [activation] = store.activations().try_into().unwrap();
    assert_eq!(activation.how, How::Online);
    assert_eq!(activation.fp, fp);
    assert!(!activation.counted);
}

#[test]
fn sign_request_refuses_an_unreadable_pc() {
    let store = store();
    let dir = short_dir();
    let out = dir.path().join("x.lic");

    let result = store.sign_request(
        &TestSigner { seed: SEED },
        &[String::new(), String::new()],
        &out,
        true,
        T0,
    );

    assert!(
        matches!(result, Err(AdminError::UnreadablePc)),
        "{result:?}"
    );
    assert!(result.unwrap_err().to_string().contains("unreadable"));
    assert!(!out.exists());
    assert!(store.activations().is_empty());
}

#[test]
fn sign_request_refuses_a_mistyped_code() {
    let store = store();
    let dir = short_dir();
    let out = dir.path().join("x.lic");
    let mut code = request_code(&store.key, &pc("kasir"));
    let last = code.pop().unwrap();
    code.push(if last == '0' { '1' } else { '0' });

    let result = admin_cli::licence_sign_request(
        &store.db,
        &TestSigner { seed: SEED },
        &public_key(&SEED),
        &code,
        &out,
        false,
        T0,
    );

    assert!(
        matches!(result, Err(AdminError::RequestCode(LicenceError::BadCheck))),
        "{result:?}"
    );
    assert!(!out.exists());
}

#[test]
fn sign_request_refuses_an_unknown_or_blocked_key_even_with_force() {
    let store = store();
    let dir = short_dir();
    let out = dir.path().join("x.lic");
    let unknown = LicenceKey::from_random([4; 12]);

    let result = admin_cli::licence_sign_request(
        &store.db,
        &TestSigner { seed: SEED },
        &public_key(&SEED),
        &request_code(&unknown, &pc("kasir")),
        &out,
        true,
        T0,
    );
    assert!(
        matches!(result, Err(AdminError::UnknownKey(_))),
        "{result:?}"
    );

    admin_cli::licence_block(&store.db, &store.key, T0).unwrap();
    let result = store.sign_request(&TestSigner { seed: SEED }, &pc("kasir"), &out, true, T0);
    assert!(matches!(result, Err(AdminError::Blocked(_))), "{result:?}");
    assert!(!out.exists());
    assert!(store.activations().is_empty());
}

#[test]
fn sign_request_never_overwrites_a_file() {
    let store = store();
    let dir = short_dir();
    let out = dir.path().join("ada.lic");
    std::fs::write(&out, "older licence").unwrap();

    let result = store.sign_request(&TestSigner { seed: SEED }, &pc("kasir"), &out, false, T0);

    assert!(
        matches!(&result, Err(AdminError::DestinationExists(path)) if path == &out),
        "{result:?}"
    );
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "older licence");
    assert!(store.activations().is_empty());
}

/// A signer that is down.
struct DownSigner;

impl Signer for DownSigner {
    fn sign(&self, _payload: &[u8]) -> Result<[u8; 64], SignerError> {
        Err(SignerError::Unavailable(std::io::Error::other("down")))
    }
}

/// A signer signing with another seed: its signatures do not open with the public key.
struct WrongSeed;

impl Signer for WrongSeed {
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError> {
        TestSigner { seed: [1; 32] }.sign(payload)
    }
}

#[test]
fn sign_request_with_the_signer_down_keeps_the_activation_and_no_file() {
    let store = store();
    store.activate_online(&pc("first"), T0 - Duration::days(10));
    let dir = short_dir();
    let out = dir.path().join("x.lic");

    for signer in [&DownSigner as &dyn Signer, &WrongSeed] {
        let result = store.sign_request(signer, &pc("new"), &out, false, T0);
        let Err(error @ AdminError::Sign { .. }) = result else {
            panic!("{result:?}");
        };
        assert!(error.to_string().contains("again"), "{error}");
        assert!(!out.exists());
    }
    // The move was recorded once; running the command again signs it and counts nothing more.
    let moved = store.activations().pop().unwrap();
    assert!(moved.counted && moved.revoked_at.is_none());

    let signed = store
        .sign_request(&TestSigner { seed: SEED }, &pc("new"), &out, false, T0)
        .unwrap();
    assert_eq!(signed.decision, Decision::SamePc { act: moved.act });
    assert_eq!(store.activations().len(), 2);
    assert!(out.exists());
}

// ---- argument parsing -----------------------------------------------------------------------

#[test]
fn parse_reads_each_command() {
    let key = LicenceKey::from_random([6; 12]);
    let k = key.as_str();
    assert_eq!(
        LicenceCommand::parse(&[
            "licence-create",
            "--store",
            "TB Maju",
            "--edition",
            "pro",
            "--update-until",
            "2028-02-29",
            "--buyer",
            "Budi",
            "--whatsapp",
            "0812",
        ]),
        Ok(LicenceCommand::Create(KeyOptions {
            edition: LicenceEdition::Pro,
            store: "TB Maju".into(),
            buyer: Some("Budi".into()),
            whatsapp: Some("0812".into()),
            update_until: Some(date!(2028 - 02 - 29)),
        }))
    );
    assert_eq!(
        LicenceCommand::parse(&["licence-show", &k.to_lowercase()]),
        Ok(LicenceCommand::Show(key.clone()))
    );
    assert_eq!(
        LicenceCommand::parse(&["licence-change", k, "--edition", "lite"]),
        Ok(LicenceCommand::Change {
            key: key.clone(),
            edition: Some(LicenceEdition::Lite),
            update_until: None,
        })
    );
    assert_eq!(
        LicenceCommand::parse(&["licence-block", k]),
        Ok(LicenceCommand::Block(key.clone()))
    );
    assert_eq!(
        LicenceCommand::parse(&["licence-unblock", &k.to_lowercase()]),
        Ok(LicenceCommand::Unblock(key.clone()))
    );
    assert_eq!(
        LicenceCommand::parse(&["licence-sign-request", "CODE", "a.lic", "--force"]),
        Ok(LicenceCommand::SignRequest {
            code: "CODE".into(),
            out: PathBuf::from("a.lic"),
            force: true,
        })
    );
    assert_eq!(
        LicenceCommand::parse(&["licence-sign-request", "CODE", "a.lic"]),
        Ok(LicenceCommand::SignRequest {
            code: "CODE".into(),
            out: PathBuf::from("a.lic"),
            force: false,
        })
    );
}

#[test]
fn parse_refuses_mistakes() {
    let key = LicenceKey::from_random([6; 12]);
    let k = key.as_str();
    for args in [
        &["licence-create", "--store", "TB"][..],
        &["licence-create", "--edition", "standard"][..],
        &["licence-create", "--edition", "gold", "--store", "TB"][..],
        &[
            "licence-create",
            "--edition",
            "lite",
            "--store",
            "TB",
            "--store",
            "TC",
        ][..],
        &["licence-create", "--edition", "lite", "--store"][..],
        &[
            "licence-create",
            "--edition",
            "lite",
            "--store",
            "TB",
            "--update-until",
            "2027-02-30",
        ][..],
        &[
            "licence-create",
            "--edition",
            "lite",
            "--store",
            "TB",
            "--note",
            "x",
        ][..],
        &["licence-show"][..],
        &["licence-show", "STB-NOT-A-KEY"][..],
        &["licence-show", k, k][..],
        &["licence-change", k][..],
        &["licence-change", k, "--store", "TB"][..],
        &["licence-block"][..],
        &["licence-unblock"][..],
        &["licence-unblock", k, k][..],
        &["licence-unblock", "STB-NOT-A-KEY"][..],
        &["licence-sign-request", "CODE"][..],
        &["licence-sign-request", "CODE", "a.lic", "--forse"][..],
        &[
            "licence-sign-request",
            "CODE",
            "a.lic",
            "--force",
            "--force",
        ][..],
        &["licence-delete", k][..],
    ] {
        assert!(LicenceCommand::parse(args).is_err(), "accepted {args:?}");
    }
}

// ---- the real process -----------------------------------------------------------------------

/// Runs `stb-web` with only the given variables set.
fn run(vars: &[(&str, &Path)], args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_stb-web"));
    command.args(args);
    for name in [
        "STB_DATABASE_PATH",
        "STB_BASE_URL",
        "STB_WHATSAPP_NUMBER",
        "STB_CONTACT_EMAIL",
        "STB_SIGNER_SOCKET",
        "STB_LICENCE_PUBLIC_KEY",
    ] {
        command.env_remove(name);
    }
    command.env("RUST_LOG", "info");
    for (name, value) in vars {
        command.env(name, value);
    }
    command.output().expect("run stb-web")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn licence_create_prints_only_the_key() {
    let dir = short_dir();
    let database = dir.path().join("stb.db");
    drop(Db::open(&database).unwrap());

    let output = run(
        &[("STB_DATABASE_PATH", &database)],
        &["licence-create", "--edition", "standard", "--store", "Uji"],
    );

    assert!(output.status.success(), "{output:?}");
    let stdout = text(&output.stdout);
    let key = LicenceKey::parse(stdout.trim_end()).unwrap();
    assert_eq!(stdout, format!("{}\n", key.as_str()));
    let stored = repo::find_key(&Db::open(&database).unwrap().lock_blocking(), &key)
        .unwrap()
        .unwrap();
    assert_eq!(stored.store_name, "Uji");
    assert!(text(&output.stderr).contains("standard"), "{output:?}");
}

#[test]
fn licence_commands_print_the_usage_on_wrong_arguments() {
    for args in [
        &["licence-create"][..],
        &["licence-show"][..],
        &["licence-sign-request", "x"][..],
        &["licence-unblock"][..],
    ] {
        let output = run(&[], args);

        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains("licence-sign-request <code> <out.lic> [--force]"),
            "{args:?}: {stderr}"
        );
        assert!(
            stderr.contains("stb-web licence-unblock <key>"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn licence_show_of_an_unknown_key_exits_1() {
    let dir = short_dir();
    let database = dir.path().join("stb.db");
    drop(Db::open(&database).unwrap());
    let key = LicenceKey::from_random([4; 12]);

    let output = run(
        &[("STB_DATABASE_PATH", &database)],
        &["licence-show", key.as_str()],
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(text(&output.stdout).is_empty());
    assert!(
        text(&output.stderr).contains("no licence key"),
        "{output:?}"
    );
}

#[test]
fn licence_sign_request_through_the_signer_socket() {
    let dir = short_dir();
    let socket = dir.path().join("s");
    let log = dir.path().join("log");
    let service = Arc::new(SigningService::new(SEED, 1, &log, Arc::new(SystemClock)).unwrap());
    let listener = signer::bind(&socket).unwrap();
    std::thread::spawn(move || signer::serve(listener, service));

    let database = dir.path().join("stb.db");
    let key = LicenceKey::from_random([5; 12]);
    repo::create_key(
        &Db::open(&database).unwrap().lock_blocking(),
        &NewKey {
            key: key.clone(),
            buyer_name: None,
            whatsapp: None,
            store_name: "TB Sinar".into(),
            edition: LicenceEdition::Lite,
            update_until: date!(2027 - 12 - 31),
            note: None,
        },
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let out = dir.path().join("sinar.lic");
    let public = PathBuf::from(base32::encode(&public_key(&SEED)));

    let output = run(
        &[
            ("STB_DATABASE_PATH", &database),
            ("STB_SIGNER_SOCKET", &socket),
            ("STB_LICENCE_PUBLIC_KEY", &public),
        ],
        &[
            "licence-sign-request",
            &request_code(&key, &pc("kasir")),
            out.to_str().unwrap(),
        ],
    );

    assert!(output.status.success(), "{output:?}");
    assert!(
        text(&output.stdout).contains(&out.display().to_string()),
        "{output:?}"
    );
    let Opened::Licence(licence) = open(&std::fs::read_to_string(&out).unwrap(), &keys()).unwrap()
    else {
        panic!("not a licence");
    };
    assert_eq!(licence.store, "TB Sinar");
    // The signer logged it.
    assert!(
        std::fs::read_to_string(&log)
            .unwrap()
            .contains(key.as_str())
    );
}

#[test]
fn licence_sign_request_needs_the_signer_settings() {
    let dir = short_dir();
    let database = dir.path().join("stb.db");
    drop(Db::open(&database).unwrap());
    let out = dir.path().join("x.lic");
    let key = LicenceKey::from_random([5; 12]);

    let output = run(
        &[("STB_DATABASE_PATH", &database)],
        &[
            "licence-sign-request",
            &request_code(&key, &pc("kasir")),
            out.to_str().unwrap(),
        ],
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        text(&output.stderr).contains("STB_SIGNER_SOCKET"),
        "{output:?}"
    );
    assert!(!out.exists());
}

// ---- licence-open (fix round 1) -------------------------------------------------------------

#[test]
fn open_prints_the_fields_of_a_licence() {
    let store = store();
    let dir = short_dir();
    let out = dir.path().join("toko.lic");
    let fp = [pc("kasir")[0].clone(), String::new()];
    let signed = store
        .sign_request(&TestSigner { seed: SEED }, &fp, &out, false, T0)
        .unwrap();

    let text = admin_cli::licence_open(&out, &public_key(&SEED)).unwrap();

    for expected in [
        "kind          licence".to_owned(),
        format!("key           {}", store.key.as_str()),
        "store         TB Maju Jaya".to_owned(),
        "edition       standard".to_owned(),
        "flags         price_levels credit_rules quote_order delivery purchasing".to_owned(),
        "max users     5".to_owned(),
        "devices       1".to_owned(),
        "issued        2027-01-04T02:00:00Z".to_owned(),
        "update until  2027-12-05".to_owned(),
        format!("act           {}", signed.act),
        format!("parts         {} -", fp[0]),
    ] {
        assert!(text.contains(&expected), "missing {expected:?} in:\n{text}");
    }
}

#[test]
fn open_prints_a_notice() {
    let store = store();
    let row = repo::find_key(&store.db.lock_blocking(), &store.key)
        .unwrap()
        .unwrap();
    let notice = stb_web::licence::issue::signed_notice(
        &TestSigner { seed: SEED },
        &public_key(&SEED),
        stb_licence::NoticeKind::Moved,
        &row,
        7,
        T0,
    )
    .unwrap();
    let dir = short_dir();
    let file = dir.path().join("notice.txt");
    std::fs::write(&file, format!("  {notice}\n")).unwrap();

    let text = admin_cli::licence_open(&file, &public_key(&SEED)).unwrap();

    assert_eq!(
        text,
        format!(
            "kind          notice moved\nkey           {}\nact           7\nat            \
             2027-01-04T02:00:00Z\n",
            store.key.as_str()
        )
    );
}

#[test]
fn open_refuses_another_key_a_damaged_text_and_a_missing_file() {
    let store = store();
    let dir = short_dir();
    let out = dir.path().join("toko.lic");
    store
        .sign_request(&TestSigner { seed: SEED }, &pc("kasir"), &out, false, T0)
        .unwrap();

    let other = admin_cli::licence_open(&out, &public_key(&[1; 32]));
    assert!(
        matches!(
            &other,
            Err(AdminError::NotOpened {
                source: LicenceError::BadSignature,
                ..
            })
        ),
        "{other:?}"
    );

    let damaged = dir.path().join("rusak.lic");
    std::fs::write(&damaged, "STB1-NOT-A-LICENCE").unwrap();
    let result = admin_cli::licence_open(&damaged, &public_key(&SEED));
    assert!(
        matches!(
            &result,
            Err(AdminError::NotOpened {
                source: LicenceError::Damaged,
                ..
            })
        ),
        "{result:?}"
    );

    let huge = dir.path().join("besar.lic");
    std::fs::write(&huge, "A".repeat(70 * 1024)).unwrap();
    let result = admin_cli::licence_open(&huge, &public_key(&SEED));
    assert!(
        matches!(&result, Err(AdminError::NotOpened { .. })),
        "{result:?}"
    );

    let missing = admin_cli::licence_open(&dir.path().join("tidak-ada.lic"), &public_key(&SEED));
    assert!(
        matches!(&missing, Err(AdminError::Io { .. })),
        "{missing:?}"
    );
}

#[test]
fn licence_open_through_the_binary() {
    let store = store();
    let dir = short_dir();
    let out = dir.path().join("toko.lic");
    store
        .sign_request(&TestSigner { seed: SEED }, &pc("kasir"), &out, false, T0)
        .unwrap();
    let public = PathBuf::from(base32::encode(&public_key(&SEED)));

    let output = run(
        &[("STB_LICENCE_PUBLIC_KEY", &public)],
        &["licence-open", out.to_str().unwrap()],
    );
    assert!(output.status.success(), "{output:?}");
    assert!(
        text(&output.stdout).contains("store         TB Maju Jaya"),
        "{output:?}"
    );

    let missing = run(&[], &["licence-open", out.to_str().unwrap()]);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    assert!(
        text(&missing.stderr).contains("STB_LICENCE_PUBLIC_KEY"),
        "{missing:?}"
    );
}

// ---- warnings and messages (fix round 1) ----------------------------------------------------

#[test]
fn a_past_update_until_warns() {
    // T0 is 2027-01-04 in Jakarta.
    let warning = admin_cli::past_update_until_warning(date!(2027 - 01 - 03), T0).unwrap();
    assert!(warning.contains("2027-01-03"), "{warning}");
    assert_eq!(
        admin_cli::past_update_until_warning(date!(2027 - 01 - 04), T0),
        None
    );
    assert_eq!(
        admin_cli::past_update_until_warning(date!(2028 - 01 - 04), T0),
        None
    );
}

#[test]
fn licence_create_with_a_past_update_until_warns_and_proceeds() {
    let dir = short_dir();
    let database = dir.path().join("stb.db");
    drop(Db::open(&database).unwrap());

    let output = run(
        &[("STB_DATABASE_PATH", &database)],
        &[
            "licence-create",
            "--edition",
            "lite",
            "--store",
            "Uji",
            "--update-until",
            "2020-01-01",
        ],
    );

    assert!(output.status.success(), "{output:?}");
    assert!(text(&output.stderr).contains("warning"), "{output:?}");
    LicenceKey::parse(text(&output.stdout).trim_end()).unwrap();
}

#[test]
fn a_write_failure_after_the_commit_says_the_activation_is_recorded() {
    let error = AdminError::NotWritten {
        act: 12,
        path: PathBuf::from("/x/toko.lic"),
        source: std::io::Error::other("disk full"),
    };
    let message = error.to_string();
    for expected in [
        "activation 12 is recorded",
        "/x/toko.lic",
        "disk full",
        "counts nothing",
    ] {
        assert!(message.contains(expected), "{expected:?} in {message}");
    }
}
