//! The licence tables and the activation rules (ADR-0105 §1–§3, plan 27 Task 4).

use rusqlite::{Connection, TransactionBehavior};
use stb_licence::{LicenceEdition, LicenceKey, PartKind, fingerprint_part};
use stb_web::db::Db;
use stb_web::licence::rules::{self, Decision, MOVE_WINDOW, MOVES_PER_YEAR};
use stb_web::licence::{ActivationRow, How, NewKey, repo};
use time::macros::{date, datetime};
use time::{Duration, OffsetDateTime};

/// Day 0 of the tests.
const DAY0: OffsetDateTime = datetime!(2027-01-04 02:00:00 UTC);

fn day(n: i64) -> OffsetDateTime {
    DAY0 + Duration::days(n)
}

/// The two parts of the PC called `name`.
fn pc(name: &str) -> [String; 2] {
    [
        fingerprint_part(PartKind::MachineGuid, &format!("guid-{name}")),
        fingerprint_part(PartKind::VolumeSerial, &format!("vol-{name}")),
    ]
}

fn key(byte: u8) -> LicenceKey {
    LicenceKey::from_random([byte; 12])
}

fn new_key(byte: u8) -> NewKey {
    NewKey {
        key: key(byte),
        buyer_name: Some("Budi".into()),
        whatsapp: Some("+6281234567890".into()),
        store_name: "TB Maju Jaya".into(),
        edition: LicenceEdition::Standard,
        update_until: date!(2028 - 01 - 04),
        note: None,
    }
}

fn active_row(act: i64, fp: [String; 2]) -> ActivationRow {
    ActivationRow {
        act,
        key_id: 1,
        fp,
        activated_at: DAY0,
        revoked_at: None,
        signed_at: Some(DAY0),
        how: How::Online,
        counted: false,
    }
}

/// One activation request as the API and the server commands run it: [`repo::activate`] in one
/// `Immediate` transaction, committed. Returns the decision and the `act` to sign.
fn activate(
    conn: &mut Connection,
    key_id: i64,
    fp: &[String; 2],
    how: How,
    force: bool,
    now: OffsetDateTime,
) -> (Decision, Option<i64>) {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let activated = repo::activate(&tx, key_id, fp, how, force, now).unwrap();
    tx.commit().unwrap();
    (activated.decision, activated.act)
}

/// A database with one key; returns the database and the key's id.
fn db_with_key() -> (Db, i64) {
    let db = Db::open_in_memory().unwrap();
    let id = repo::create_key(&db.lock_blocking(), &new_key(7), day(-30)).unwrap();
    (db, id)
}

#[test]
fn first_activation_is_not_counted() {
    assert_eq!(
        rules::decide(None, false, 0, &pc("one"), false),
        Decision::First
    );

    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let (decision, act) = activate(&mut conn, id, &pc("one"), How::Online, false, day(0));
    assert_eq!(decision, Decision::First);

    let active = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(Some(active.act), act);
    assert_eq!(active.fp, pc("one"));
    assert!(!active.counted);
    assert_eq!(active.how, How::Online);
    assert_eq!(active.activated_at, day(0));
    assert_eq!(active.signed_at, Some(day(0)));
    assert_eq!(active.revoked_at, None);
    assert!(repo::has_activations(&conn, id).unwrap());
    assert_eq!(
        repo::counted_moves_since(&conn, id, day(0) - MOVE_WINDOW).unwrap(),
        0
    );
}

#[test]
fn same_pc_on_either_part_counts_nothing() {
    let [a, b] = pc("one");
    let [x, y] = pc("two");
    let active = active_row(5, [a.clone(), b.clone()]);
    for fp in [
        [a.clone(), b.clone()],
        [a.clone(), y.clone()],
        [x.clone(), b.clone()],
        [a.clone(), String::new()],
        [String::new(), b.clone()],
    ] {
        // Even with the limit reached: the same PC is never a move.
        assert_eq!(
            rules::decide(Some(&active), true, MOVES_PER_YEAR, &fp, false),
            Decision::SamePc { act: 5 },
            "{fp:?}"
        );
    }
    // A stored part the PC could not read matches nothing.
    let half = active_row(5, [a.clone(), String::new()]);
    assert_eq!(
        rules::decide(Some(&half), true, 0, &[x.clone(), String::new()], false),
        Decision::Move { revoke: Some(5) }
    );
    // Parts swapped are not the same PC: A is compared with A, B with B.
    assert_eq!(
        rules::decide(Some(&active), true, 0, &[b.clone(), a.clone()], false),
        Decision::Move { revoke: Some(5) }
    );

    // Through the tables: one part changed keeps the act, counts nothing, and stores the new parts.
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let (_, first) = activate(&mut conn, id, &pc("one"), How::Online, false, day(0));
    let changed = [a.clone(), y.clone()];
    let (decision, again) = activate(&mut conn, id, &changed, How::Online, false, day(3));
    assert_eq!(
        decision,
        Decision::SamePc {
            act: first.unwrap()
        }
    );
    assert_eq!(again, first);
    let row = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(row.fp, changed);
    assert_eq!(row.signed_at, Some(day(3)));
    assert_eq!(row.activated_at, day(0));
    assert_eq!(
        repo::counted_moves_since(&conn, id, day(3) - MOVE_WINDOW).unwrap(),
        0
    );
    let rows: i64 = conn
        .query_row("SELECT count(*) FROM activation", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

#[test]
fn three_moves_then_limit() {
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let (first, mut current) = activate(&mut conn, id, &pc("first"), How::Online, false, day(-10));
    assert_eq!(first, Decision::First);

    for (n, at) in [0, 100, 200].into_iter().enumerate() {
        let (decision, act) = activate(
            &mut conn,
            id,
            &pc(&format!("move{n}")),
            How::Online,
            false,
            day(at),
        );
        assert_eq!(decision, Decision::Move { revoke: current }, "day {at}");
        current = act;
    }
    assert_eq!(
        repo::counted_moves_since(&conn, id, day(300) - MOVE_WINDOW).unwrap(),
        3
    );

    let (decision, act) = activate(&mut conn, id, &pc("day300"), How::Online, false, day(300));
    assert_eq!(decision, Decision::LimitReached);
    assert_eq!(act, None);
    // Refused: the active activation is still the day-200 one.
    let active = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(Some(active.act), current);
    assert_eq!(active.fp, pc("move2"));

    // Day 366: the day-0 move is more than 365 days old.
    assert_eq!(
        repo::counted_moves_since(&conn, id, day(366) - MOVE_WINDOW).unwrap(),
        2
    );
    let (decision, act) = activate(&mut conn, id, &pc("day366"), How::Online, false, day(366));
    assert_eq!(decision, Decision::Move { revoke: current });

    // Every older activation is revoked; the new one alone is active.
    let active = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(Some(active.act), act);
    let (revoked, counted): (i64, i64) = conn
        .query_row(
            "SELECT count(revoked_at), sum(counted) FROM activation",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((revoked, counted), (4, 4));
}

#[test]
fn a_move_exactly_365_days_old_still_counts() {
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    activate(&mut conn, id, &pc("first"), How::Online, false, day(-10));
    for (n, at) in [0, 100, 200].into_iter().enumerate() {
        activate(
            &mut conn,
            id,
            &pc(&format!("move{n}")),
            How::Online,
            false,
            day(at),
        );
    }
    let (decision, _) = activate(&mut conn, id, &pc("edge"), How::Online, false, day(365));
    assert_eq!(decision, Decision::LimitReached);
    let one_second_later = day(365) + Duration::seconds(1);
    let (decision, _) = activate(
        &mut conn,
        id,
        &pc("edge"),
        How::Online,
        false,
        one_second_later,
    );
    assert!(matches!(decision, Decision::Move { .. }), "{decision:?}");
}

#[test]
fn force_goes_beyond_the_limit() {
    let active = active_row(9, pc("one"));
    assert_eq!(
        rules::decide(Some(&active), true, MOVES_PER_YEAR, &pc("two"), false),
        Decision::LimitReached
    );
    assert_eq!(
        rules::decide(Some(&active), true, MOVES_PER_YEAR, &pc("two"), true),
        Decision::Move { revoke: Some(9) }
    );
    assert_eq!(
        rules::decide(Some(&active), true, MOVES_PER_YEAR + 5, &pc("two"), true),
        Decision::Move { revoke: Some(9) }
    );
    // Under the limit force changes nothing.
    assert_eq!(
        rules::decide(Some(&active), true, MOVES_PER_YEAR - 1, &pc("two"), false),
        Decision::Move { revoke: Some(9) }
    );

    // Through the tables: support's forced move is recorded as `support` and counted.
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    activate(&mut conn, id, &pc("first"), How::Online, false, day(-10));
    for (n, at) in [0, 1, 2].into_iter().enumerate() {
        activate(
            &mut conn,
            id,
            &pc(&format!("move{n}")),
            How::Online,
            false,
            day(at),
        );
    }
    let (decision, act) = activate(&mut conn, id, &pc("support"), How::Support, true, day(3));
    assert!(
        matches!(decision, Decision::Move { revoke: Some(_) }),
        "{decision:?}"
    );
    let active = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(Some(active.act), act);
    assert_eq!(active.how, How::Support);
    assert!(active.counted);
    assert_eq!(
        repo::counted_moves_since(&conn, id, day(3) - MOVE_WINDOW).unwrap(),
        4
    );
}

#[test]
fn both_parts_empty_is_unreadable() {
    let empty = [String::new(), String::new()];
    assert_eq!(
        rules::decide(None, false, 0, &empty, false),
        Decision::UnreadablePc
    );
    let active = active_row(3, pc("one"));
    assert_eq!(
        rules::decide(Some(&active), true, 0, &empty, true),
        Decision::UnreadablePc
    );
    // One part is enough.
    let [a, _] = pc("one");
    assert_eq!(
        rules::decide(None, false, 0, &[String::new(), a], false),
        Decision::First
    );

    // The table refuses a row with both parts empty too.
    let (db, id) = db_with_key();
    let conn = db.lock_blocking();
    assert!(repo::record_activation(&conn, id, &empty, How::Online, false, day(0)).is_err());
}

#[test]
fn a_key_with_activations_but_none_active_is_a_counted_move() {
    // Not reachable today (ruling Z16): decided as a move with nothing to revoke.
    assert_eq!(
        rules::decide(None, true, 0, &pc("two"), false),
        Decision::Move { revoke: None }
    );
    assert_eq!(
        rules::decide(None, true, MOVES_PER_YEAR, &pc("two"), false),
        Decision::LimitReached
    );
}

#[test]
fn a_second_active_activation_and_a_double_revoke_are_refused() {
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let (_, act) = activate(&mut conn, id, &pc("one"), How::Online, false, day(0));
    let act = act.unwrap();
    // Recording without revoking first breaks the one-active rule.
    assert!(repo::record_activation(&conn, id, &pc("two"), How::Online, true, day(1)).is_err());
    repo::revoke(&conn, act, day(1)).unwrap();
    // Revoking again (or an unknown act) is an error, so the transaction rolls back.
    assert!(repo::revoke(&conn, act, day(2)).is_err());
    assert!(repo::revoke(&conn, act + 100, day(2)).is_err());
    let revoked_at: String = conn
        .query_row(
            "SELECT revoked_at FROM activation WHERE act = ?1",
            [act],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(revoked_at, "2027-01-05T02:00:00Z");
    assert!(repo::mark_signed(&conn, act + 100, &pc("one"), day(2)).is_err());
}

#[test]
fn acts_are_never_given_twice() {
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let (_, first) = activate(&mut conn, id, &pc("one"), How::Online, false, day(0));
    let first = first.unwrap();
    assert!(first > 0);
    conn.execute("DELETE FROM activation WHERE act = ?1", [first])
        .unwrap();
    let (_, second) = activate(&mut conn, id, &pc("one"), How::Online, false, day(1));
    assert!(second.unwrap() > first);
}

#[test]
fn keys_are_created_found_changed_and_blocked() {
    let (db, id) = db_with_key();
    let conn = db.lock_blocking();
    let found = repo::find_key(&conn, &key(7)).unwrap().unwrap();
    assert_eq!(found.id, id);
    assert_eq!(found.key, key(7));
    assert_eq!(found.buyer_name.as_deref(), Some("Budi"));
    assert_eq!(found.whatsapp.as_deref(), Some("+6281234567890"));
    assert_eq!(found.store_name, "TB Maju Jaya");
    assert_eq!(found.edition, LicenceEdition::Standard);
    assert_eq!(found.update_until, date!(2028 - 01 - 04));
    assert_eq!(found.created_at, day(-30));
    assert_eq!(found.changed_at, None);
    assert_eq!(found.blocked_at, None);
    assert_eq!(found.note, None);
    let stored: (String, String, String) = conn
        .query_row(
            "SELECT key, update_until, created_at FROM licence_key",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        stored,
        (
            key(7).as_str().to_string(),
            "2028-01-04".to_string(),
            "2026-12-05T02:00:00Z".to_string()
        )
    );

    assert_eq!(repo::find_key(&conn, &key(8)).unwrap(), None);
    // The same key twice is refused.
    assert!(repo::create_key(&conn, &new_key(7), day(0)).is_err());

    repo::change_key(&conn, id, Some(LicenceEdition::Pro), None, day(1)).unwrap();
    let changed = repo::find_key(&conn, &key(7)).unwrap().unwrap();
    assert_eq!(changed.edition, LicenceEdition::Pro);
    assert_eq!(changed.update_until, date!(2028 - 01 - 04));
    assert_eq!(changed.changed_at, Some(day(1)));
    repo::change_key(&conn, id, None, Some(date!(2029 - 01 - 04)), day(2)).unwrap();
    let renewed = repo::find_key(&conn, &key(7)).unwrap().unwrap();
    assert_eq!(renewed.edition, LicenceEdition::Pro);
    assert_eq!(renewed.update_until, date!(2029 - 01 - 04));
    assert_eq!(renewed.changed_at, Some(day(2)));
    assert!(repo::change_key(&conn, id + 1, Some(LicenceEdition::Lite), None, day(2)).is_err());

    repo::block_key(&conn, id, day(4)).unwrap();
    // Blocking again keeps the first time.
    repo::block_key(&conn, id, day(5)).unwrap();
    let blocked = repo::find_key(&conn, &key(7)).unwrap().unwrap();
    assert_eq!(blocked.blocked_at, Some(day(4)));
    assert!(repo::block_key(&conn, id + 1, day(5)).is_err());
}

#[test]
fn timestamps_are_stored_in_utc_to_the_second() {
    let (db, id) = db_with_key();
    let conn = db.lock_blocking();
    let wib = time::UtcOffset::from_hms(7, 0, 0).unwrap();
    let at = (day(0) + Duration::nanoseconds(123_456_789)).to_offset(wib);
    let act = repo::record_activation(&conn, id, &pc("one"), How::RequestCode, false, at).unwrap();
    let (activated_at, how): (String, String) = conn
        .query_row(
            "SELECT activated_at, how FROM activation WHERE act = ?1",
            [act],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(activated_at, "2027-01-04T02:00:00Z");
    assert_eq!(how, "request_code");
    let row = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(row.activated_at, day(0));
    assert_eq!(row.how, How::RequestCode);
    assert_eq!(row.signed_at, None);
}

#[test]
fn migration_2_applies_and_refuses_a_bad_edition() {
    // A version-1 database (the live site's today) with a lead in it.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stb.db");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../migrations/0001_lead.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute(
            "INSERT INTO lead (kind, name, whatsapp, store_name, consent_at, created_at) \
             VALUES ('waitlist', 'n', '+6281234567890', 's', 't', 't')",
            [],
        )
        .unwrap();
    }
    let db = Db::open(&path).unwrap();
    let conn = db.lock_blocking();
    let (version, leads, tables): (i64, i64, i64) = conn
        .query_row(
            "SELECT (SELECT user_version FROM pragma_user_version), \
             (SELECT count(*) FROM lead), \
             (SELECT count(*) FROM sqlite_schema WHERE type = 'table' \
              AND name IN ('licence_key', 'activation'))",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((version, leads, tables), (3, 1, 2));

    let insert_key = |edition: &str| {
        conn.execute(
            "INSERT INTO licence_key (key, store_name, edition, update_until, created_at) \
             VALUES (?1, 's', ?2, '2028-01-01', '2027-01-01T00:00:00Z')",
            [format!("STB-{edition}"), edition.to_string()],
        )
    };
    for bad in ["trial", "Pro", "", "enterprise"] {
        assert!(insert_key(bad).is_err(), "{bad:?}");
    }
    for good in ["lite", "standard", "pro"] {
        insert_key(good).unwrap();
    }
    let insert_activation = |how: &str, counted: i64| {
        conn.execute(
            "INSERT INTO activation (key_id, part_a, part_b, activated_at, how, counted) \
             VALUES ((SELECT id FROM licence_key WHERE edition = 'lite'), 'AAAAAAAA', '', \
             '2027-01-01T00:00:00Z', ?1, ?2)",
            rusqlite::params![how, counted],
        )
    };
    assert!(insert_activation("web", 0).is_err());
    assert!(insert_activation("online", 2).is_err());
    // An activation of a key that does not exist is refused (foreign keys on).
    assert!(
        conn.execute(
            "INSERT INTO activation (key_id, part_a, part_b, activated_at, how, counted) \
             VALUES (999, 'AAAAAAAA', '', '2027-01-01T00:00:00Z', 'online', 0)",
            [],
        )
        .is_err()
    );
    insert_activation("online", 0).unwrap();
}

#[test]
fn a_failure_after_the_revoke_leaves_the_old_activation_active() {
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let (_, first) = activate(&mut conn, id, &pc("one"), How::Online, false, day(0));
    // Any insert into `activation` now fails: the move's record, after its revoke.
    conn.execute_batch(
        "CREATE TEMP TRIGGER fail_record BEFORE INSERT ON activation \
         BEGIN SELECT RAISE(ABORT, 'record fails'); END;",
    )
    .unwrap();
    {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let result = repo::activate(&tx, id, &pc("two"), How::Online, false, day(1));
        assert!(result.is_err(), "{result:?}");
        // Dropped without commit: rolled back.
    }
    conn.execute_batch("DROP TRIGGER temp.fail_record").unwrap();

    let active = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(Some(active.act), first);
    assert_eq!(active.revoked_at, None);
    assert_eq!(active.fp, pc("one"));
    assert_eq!(active.signed_at, Some(day(0)));
    let rows: i64 = conn
        .query_row("SELECT count(*) FROM activation", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

/// `act, how, counted, revoked_at, signed_at` of one `activation` row.
type ActivationColumns = (i64, String, bool, Option<String>, Option<String>);

#[test]
fn activate_records_first_uncounted_and_moves_counted() {
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let first = repo::activate(&tx, id, &pc("one"), How::RequestCode, false, day(0)).unwrap();
    assert_eq!(first.decision, Decision::First);
    let moved = repo::activate(&tx, id, &pc("two"), How::Online, false, day(1)).unwrap();
    assert_eq!(moved.decision, Decision::Move { revoke: first.act });
    let refused = repo::activate(
        &tx,
        id,
        &[String::new(), String::new()],
        How::Online,
        false,
        day(2),
    )
    .unwrap();
    assert_eq!(refused.decision, Decision::UnreadablePc);
    assert_eq!(refused.act, None);
    tx.commit().unwrap();

    let rows: Vec<ActivationColumns> = conn
        .prepare("SELECT act, how, counted, revoked_at, signed_at FROM activation ORDER BY act")
        .unwrap()
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let (a, b) = (first.act.unwrap(), moved.act.unwrap());
    assert_eq!(
        rows,
        [
            (
                a,
                "request_code".to_string(),
                false,
                Some("2027-01-05T02:00:00Z".to_string()),
                Some("2027-01-04T02:00:00Z".to_string())
            ),
            (
                b,
                "online".to_string(),
                true,
                None,
                Some("2027-01-05T02:00:00Z".to_string())
            ),
        ]
    );
}

#[test]
fn an_unread_part_never_wipes_a_known_one() {
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let [a, b] = pc("one");
    let (_, act) = activate(&mut conn, id, &pc("one"), How::Online, false, day(0));
    // Same PC, part B unread this time: B stays known.
    let (decision, again) = activate(
        &mut conn,
        id,
        &[a.clone(), String::new()],
        How::Online,
        false,
        day(1),
    );
    assert_eq!(decision, Decision::SamePc { act: act.unwrap() });
    assert_eq!(again, act);
    let row = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(row.fp, [a.clone(), b.clone()]);
    assert_eq!(row.signed_at, Some(day(1)));
    // Part A changed and B read again: A is replaced, B kept.
    let [x, _] = pc("two");
    activate(
        &mut conn,
        id,
        &[x.clone(), b.clone()],
        How::Online,
        false,
        day(2),
    );
    let row = repo::active_activation(&conn, id).unwrap().unwrap();
    assert_eq!(row.fp, [x, b]);
}

#[test]
fn mark_signed_refuses_a_revoked_activation() {
    let (db, id) = db_with_key();
    let mut conn = db.lock_blocking();
    let (_, old) = activate(&mut conn, id, &pc("one"), How::Online, false, day(0));
    activate(&mut conn, id, &pc("two"), How::Online, false, day(1));
    let old = old.unwrap();
    assert!(repo::mark_signed(&conn, old, &pc("three"), day(2)).is_err());
    let (part_a, signed_at): (String, String) = conn
        .query_row(
            "SELECT part_a, signed_at FROM activation WHERE act = ?1",
            [old],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(part_a, pc("one")[0]);
    assert_eq!(signed_at, "2027-01-04T02:00:00Z");
}

#[test]
fn change_key_with_nothing_to_change_is_refused() {
    let (db, id) = db_with_key();
    let conn = db.lock_blocking();
    repo::change_key(&conn, id, Some(LicenceEdition::Pro), None, day(1)).unwrap();
    assert!(repo::change_key(&conn, id, None, None, day(2)).is_err());
    let row = repo::find_key(&conn, &key(7)).unwrap().unwrap();
    assert_eq!(row.changed_at, Some(day(1)));
    assert_eq!(row.edition, LicenceEdition::Pro);
}
