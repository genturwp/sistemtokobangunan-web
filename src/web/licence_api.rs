//! The licence API: `POST /api/lisensi/aktivasi` and `POST /api/lisensi/status` (ADR-0104,
//! ADR-0105 §1–§3; RFC-0006 *The website*; plan 27 rulings L11–L13, Z15, Z18, Z21).
//!
//! A request is `{"key","fp":[a,b],"app_version"}`, plus `"act"` for status; an unknown field is
//! `bad_request`. Every answer is JSON with a `result`: HTTP 200 for each of them, 503 with
//! `busy` when no signed text could be made (the signer down, at its cap or answering wrongly, or
//! the database failing), 429 when the client is over the rate limit ([`super::rate_limit`]).
//!
//! The database work runs on a blocking thread through [`Db::call`]; the signer is asked after
//! the database lock is released, also on a blocking thread. Logs carry only the result word:
//! never a key, an `act` or a part; `app_version` is read and dropped.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use rusqlite::{Connection, TransactionBehavior};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use stb_licence::{LicenceKey, NoticeKind, is_fingerprint_part};
use time::OffsetDateTime;

use super::AppState;
use super::rate_limit::{self, RateLimiter, WindowCounter};
use crate::db::Db;
use crate::licence::issue::{self, IssueError};
use crate::licence::repo;
use crate::licence::rules::Decision;
use crate::licence::{ActivationRow, How, KeyRow};
use crate::signer::{Clock, Signer, SignerError};

/// The activation route.
pub const ACTIVATE_PATH: &str = "/api/lisensi/aktivasi";

/// The daily check's route.
pub const STATUS_PATH: &str = "/api/lisensi/status";

/// The largest request body read; a request is about 150 bytes.
pub const MAX_BODY: usize = 4 * 1024;

/// Signed answers allowed per licence key in [`SIGN_WINDOW`] (ruling Z22), so one key cannot
/// spend the signer's hourly cap (ruling L14) for every other store. A place is reserved and
/// counted under one lock before anything is written or signed, and given back unless the
/// signer returned a signature (rulings Z24, Z28).
pub const SIGNS_PER_KEY: usize = 6;

/// The rolling window of [`SIGNS_PER_KEY`]: one hour.
pub const SIGN_WINDOW: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// The most keys the per-key count holds at once.
pub const MAX_SIGNING_KEYS: usize = 10_000;

/// What the licence API adds to the state: who signs, the clock, and the two limits.
#[derive(Clone)]
pub struct LicenceApi {
    /// `stb-signer` behind its socket in production ([`crate::signer::SocketSigner`]).
    pub signer: Arc<dyn Signer>,
    /// The time written into licences, notices and rows, and the limits' instant.
    pub clock: Arc<dyn Clock>,
    /// The per-client request count (ruling L13).
    pub limiter: Arc<RateLimiter>,
    /// The per-key count of signed answers, by `licence_key.id` (ruling Z22).
    pub signs: Arc<WindowCounter<i64>>,
}

impl LicenceApi {
    /// The API signing with `signer`, at `clock`'s time, with the limits of rulings L13 and Z22.
    pub fn new(signer: Arc<dyn Signer>, clock: Arc<dyn Clock>) -> LicenceApi {
        LicenceApi {
            signer,
            clock,
            limiter: Arc::new(RateLimiter::default()),
            signs: Arc::new(WindowCounter::new(
                SIGNS_PER_KEY,
                SIGN_WINDOW,
                MAX_SIGNING_KEYS,
            )),
        }
    }
}

impl std::fmt::Debug for LicenceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LicenceApi")
            .field("limiter", &self.limiter)
            .finish_non_exhaustive()
    }
}

/// The two routes, behind the rate limit and the body cap.
pub fn routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route(ACTIVATE_PATH, post(activate))
        .route(STATUS_PATH, post(status))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit::limit,
        ))
}

/// An error code of ruling L11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// The request is not one of the API's: not JSON, a missing or unknown field, a key or a
    /// part that is not well formed, or an `act` that is not the key's.
    BadRequest,
    /// No key is stored with this text.
    UnknownKey,
    /// The key is blocked (a refund).
    Blocked,
    /// A move beyond three counted moves in 365 days (ADR-0105 §3).
    LimitReached,
    /// The PC sent neither part (ADR-0102 §3).
    UnreadablePc,
    /// Nothing could be signed now; try again later.
    Busy,
}

impl ErrorCode {
    /// The word in the answer and the log.
    pub fn word(self) -> &'static str {
        match self {
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::UnknownKey => "unknown_key",
            ErrorCode::Blocked => "blocked",
            ErrorCode::LimitReached => "limit_reached",
            ErrorCode::UnreadablePc => "unreadable_pc",
            ErrorCode::Busy => "busy",
        }
    }
}

/// An answer of ruling L11.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Answer {
    /// An activation's licence.
    Licence { licence: String },
    /// The activation runs; with a newer licence when one was signed.
    Active {
        #[serde(skip_serializing_if = "Option::is_none")]
        licence: Option<String>,
    },
    /// The `act` the PC sent was revoked: a signed moved notice for it.
    Moved { notice: String },
    /// The key is blocked: a signed blocked notice for the `act` the PC sent.
    Blocked { notice: String },
    /// A refusal.
    Error { code: &'static str },
}

impl Answer {
    /// The word logged for the answer.
    fn word(&self) -> &'static str {
        match self {
            Answer::Licence { .. } => "licence",
            Answer::Active { licence: None } => "active",
            Answer::Active { licence: Some(_) } => "active_with_licence",
            Answer::Moved { .. } => "moved",
            Answer::Blocked { .. } => "blocked",
            Answer::Error { code } => code,
        }
    }
}

/// The JSON body of a refusal.
pub fn error_body(code: ErrorCode) -> Json<Answer> {
    Json(Answer::Error { code: code.word() })
}

/// An activation request. `app_version` is required and read, never stored or logged.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationRequest {
    key: String,
    fp: [String; 2],
    #[serde(rename = "app_version")]
    _app_version: String,
}

/// A status request: an activation request with the `act` of the PC's licence.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusRequest {
    key: String,
    act: i64,
    fp: [String; 2],
    #[serde(rename = "app_version")]
    _app_version: String,
}

/// `POST /api/lisensi/aktivasi`: activates the key on the PC (ADR-0105 §2–§3) and answers its
/// licence, or `unknown_key`, `blocked`, `limit_reached`, `unreadable_pc`, `bad_request`.
pub async fn activate(
    State(state): State<AppState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let answer = match read::<ActivationRequest>(body) {
        Ok(request) => match valid_input(&request.key, request.fp) {
            Ok((key, fp)) => activation(&state, key, fp).await,
            Err(code) => Err(code),
        },
        Err(code) => Err(code),
    };
    respond("licence activation", answer)
}

/// `POST /api/lisensi/status`: the daily check (ADR-0104; rulings L12, Z22). Answers `active`
/// (with a newly signed licence when a sent part equals the stored one and either the key
/// changed at or after the activation's last signing or another sent part differs), a `moved`
/// notice for a revoked `act`, a `blocked` notice for a blocked key, or `unknown_key`,
/// `bad_request`, `unreadable_pc`. It never records, revokes or counts an activation.
pub async fn status(
    State(state): State<AppState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let answer = match read::<StatusRequest>(body) {
        Ok(request) => match valid_input(&request.key, request.fp) {
            Ok((key, fp)) => status_check(&state, key, request.act, fp).await,
            Err(code) => Err(code),
        },
        Err(code) => Err(code),
    };
    respond("licence status", answer)
}

/// The request body as `T`; anything else (too large, not JSON, unknown or missing fields) is
/// `bad_request`.
fn read<T: DeserializeOwned>(body: Result<Bytes, BytesRejection>) -> Result<T, ErrorCode> {
    let body = body.map_err(|_| ErrorCode::BadRequest)?;
    serde_json::from_slice(&body).map_err(|_| ErrorCode::BadRequest)
}

/// Checks the input with the licence crate (ruling Z15): the key as the store may type it, each
/// part `""` or a part; both `""` is `unreadable_pc`.
fn valid_input(key: &str, fp: [String; 2]) -> Result<(LicenceKey, [String; 2]), ErrorCode> {
    let key = LicenceKey::parse(key).map_err(|_| ErrorCode::BadRequest)?;
    if !fp
        .iter()
        .all(|part| part.is_empty() || is_fingerprint_part(part))
    {
        return Err(ErrorCode::BadRequest);
    }
    if fp.iter().all(String::is_empty) {
        return Err(ErrorCode::UnreadablePc);
    }
    Ok((key, fp))
}

/// The HTTP response of an answer: 200, or 503 for `busy`. Logs the result word.
fn respond(what: &'static str, answer: Result<Answer, ErrorCode>) -> Response {
    let answer = answer.unwrap_or_else(|code| Answer::Error { code: code.word() });
    tracing::info!(result = answer.word(), "{what}");
    let status = if answer
        == (Answer::Error {
            code: ErrorCode::Busy.word(),
        }) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (status, Json(answer)).into_response()
}

/// What the database said about an activation request.
enum ActivationStep {
    Refused(ErrorCode),
    /// Sign the licence of this activation (its parts as stored after `mark_signed`).
    Sign {
        key: Box<KeyRow>,
        activation: Box<ActivationRow>,
        place: Reservation,
    },
}

async fn activation(
    state: &AppState,
    key: LicenceKey,
    fp: [String; 2],
) -> Result<Answer, ErrorCode> {
    let now = issue::utc_second(state.licence.clock.now_utc());
    let signs = Arc::clone(&state.licence.signs);
    let instant = state.licence.clock.now();
    let step = database(&state.db, "licence activation", move |conn| {
        activation_step(conn, &key, &fp, now, |key_id| {
            Reservation::take(&signs, key_id, instant)
        })
    })
    .await?;
    match step {
        ActivationStep::Refused(code) => Err(code),
        ActivationStep::Sign {
            key,
            activation,
            place,
        } => {
            let licence = signed(state, place, "licence", move |signer, public_key| {
                issue::signed_licence(signer, public_key, &key, &activation, now)
            })
            .await?;
            Ok(Answer::Licence { licence })
        }
    }
}

/// One `Immediate` transaction: the key, its block, a place under the key's count of signed
/// answers (`reserve`, rulings Z24, Z28), [`repo::activate`], and the activation as stored.
/// Committed before anything is signed; a refusal writes nothing, so a key at its count moves
/// nothing. A refusal or an error after the place was taken drops it, which gives it back.
fn activation_step(
    conn: &mut Connection,
    key: &LicenceKey,
    fp: &[String; 2],
    now: OffsetDateTime,
    reserve: impl FnOnce(i64) -> Option<Reservation>,
) -> rusqlite::Result<ActivationStep> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(key) = repo::find_key(&tx, key)? else {
        return Ok(ActivationStep::Refused(ErrorCode::UnknownKey));
    };
    if key.blocked_at.is_some() {
        return Ok(ActivationStep::Refused(ErrorCode::Blocked));
    }
    let Some(place) = reserve(key.id) else {
        return Ok(ActivationStep::Refused(ErrorCode::Busy));
    };
    let activated = repo::activate(&tx, key.id, fp, How::Online, false, now)?;
    let step = match (activated.decision, activated.act) {
        (_, Some(act)) => {
            let activation =
                repo::find_activation(&tx, act)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            ActivationStep::Sign {
                key: Box::new(key),
                activation: Box::new(activation),
                place,
            }
        }
        (Decision::LimitReached, None) => ActivationStep::Refused(ErrorCode::LimitReached),
        (Decision::UnreadablePc, None) => ActivationStep::Refused(ErrorCode::UnreadablePc),
        // `activate` gives an `act` for every other decision.
        (_, None) => return Err(rusqlite::Error::QueryReturnedNoRows),
    };
    tx.commit()?;
    Ok(step)
}

/// What the database said about a status request.
enum StatusStep {
    Refused(ErrorCode),
    Active,
    /// Sign a notice of `kind` for `act`, dated `at`.
    Notice {
        kind: NoticeKind,
        key: Box<KeyRow>,
        act: i64,
        at: OffsetDateTime,
    },
    /// Sign a new licence for `refreshed` (the activation as it will be stored), then mark it
    /// signed, if the key and `stored` are still as read.
    Refresh {
        key: Box<KeyRow>,
        stored: Box<ActivationRow>,
        refreshed: Box<ActivationRow>,
    },
}

async fn status_check(
    state: &AppState,
    key: LicenceKey,
    act: i64,
    fp: [String; 2],
) -> Result<Answer, ErrorCode> {
    let now = issue::utc_second(state.licence.clock.now_utc());
    let sent = fp.clone();
    let step = database(&state.db, "licence status", move |conn| {
        status_step(conn, &key, act, &sent)
    })
    .await?;
    let reserve = |key_id| {
        Reservation::take(&state.licence.signs, key_id, state.licence.clock.now())
            .ok_or(ErrorCode::Busy)
    };
    match step {
        StatusStep::Refused(code) => Err(code),
        StatusStep::Active => Ok(Answer::Active { licence: None }),
        StatusStep::Notice { kind, key, act, at } => {
            let place = reserve(key.id)?;
            let notice = signed(state, place, "notice", move |signer, public_key| {
                issue::signed_notice(signer, public_key, kind, &key, act, at)
            })
            .await?;
            Ok(match kind {
                NoticeKind::Moved => Answer::Moved { notice },
                NoticeKind::Blocked => Answer::Blocked { notice },
            })
        }
        StatusStep::Refresh {
            key,
            stored,
            refreshed,
        } => {
            let place = reserve(key.id)?;
            let (signed_key, signed_activation) = (key.clone(), refreshed.clone());
            let licence = signed(state, place, "licence", move |signer, public_key| {
                issue::signed_licence(signer, public_key, &signed_key, &signed_activation, now)
            })
            .await?;
            let marked = database(&state.db, "licence status", move |conn| {
                mark_refreshed(conn, &key, &stored, &fp, now)
            })
            .await?;
            if marked {
                Ok(Answer::Active {
                    licence: Some(licence),
                })
            } else {
                tracing::info!("licence status: the key or activation changed while signing");
                Err(ErrorCode::Busy)
            }
        }
    }
}

/// Reads the key and the activation `act` and decides the answer of ruling L12. Writes nothing.
fn status_step(
    conn: &mut Connection,
    key: &LicenceKey,
    act: i64,
    sent: &[String; 2],
) -> rusqlite::Result<StatusStep> {
    let Some(key) = repo::find_key(conn, key)? else {
        return Ok(StatusStep::Refused(ErrorCode::UnknownKey));
    };
    let Some(stored) = repo::find_activation(conn, act)?.filter(|row| row.key_id == key.id) else {
        return Ok(StatusStep::Refused(ErrorCode::BadRequest));
    };
    if let Some(at) = stored.revoked_at {
        return Ok(StatusStep::Notice {
            kind: NoticeKind::Moved,
            key: Box::new(key),
            act,
            at,
        });
    }
    if let Some(at) = key.blocked_at {
        return Ok(StatusStep::Notice {
            kind: NoticeKind::Blocked,
            key: Box::new(key),
            act,
            at,
        });
    }
    // Ruling Z22: only the same PC (a sent part equal to the stored one, ADR-0105 §2) is ever
    // re-signed; a PC matching no stored part gets `active` and the activation stays as it is.
    // A change in the same second as the last signing counts (ruling Z23): the stored times
    // are whole seconds.
    let changed_since_signed = match (key.changed_at, stored.signed_at) {
        (Some(changed), Some(signed)) => changed >= signed,
        (Some(_), None) => true,
        (None, _) => false,
    };
    let part_changed = (0..2).any(|i| !sent[i].is_empty() && sent[i] != stored.fp[i]);
    let part_same = (0..2).any(|i| !sent[i].is_empty() && sent[i] == stored.fp[i]);
    if part_same && (changed_since_signed || part_changed) {
        let mut refreshed = stored.clone();
        refreshed.fp = parts_after_signing(&stored.fp, sent);
        Ok(StatusStep::Refresh {
            key: Box::new(key),
            stored: Box::new(stored),
            refreshed: Box::new(refreshed),
        })
    } else {
        Ok(StatusStep::Active)
    }
}

/// The parts [`repo::mark_signed`] stores: each sent part, or the stored one where the PC sent
/// `""` (ruling Z18).
fn parts_after_signing(stored: &[String; 2], sent: &[String; 2]) -> [String; 2] {
    [0, 1].map(|i| {
        if sent[i].is_empty() {
            stored[i].clone()
        } else {
            sent[i].clone()
        }
    })
}

/// After a refreshed licence is signed: in one `Immediate` transaction, [`repo::mark_signed`]
/// the activation at `now` with the sent parts, but only if the key and the activation are
/// still exactly as read before signing. `false` (nothing written) when either changed, so a
/// licence signed for an old state is never answered and the next check decides again.
fn mark_refreshed(
    conn: &mut Connection,
    key: &KeyRow,
    stored: &ActivationRow,
    sent: &[String; 2],
    now: OffsetDateTime,
) -> rusqlite::Result<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unchanged = repo::find_key(&tx, &key.key)?.as_ref() == Some(key)
        && repo::find_activation(&tx, stored.act)?.as_ref() == Some(stored);
    if !unchanged {
        return Ok(false);
    }
    repo::mark_signed(&tx, stored.act, sent, now)?;
    tx.commit()?;
    Ok(true)
}

/// Runs `f` on the database's blocking thread; a failure is logged and answered `busy`.
async fn database<T, F>(db: &Db, what: &'static str, f: F) -> Result<T, ErrorCode>
where
    F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    T: Send + 'static,
{
    db.call(f).await.map_err(|error| {
        tracing::error!(%error, "{what}: database error");
        ErrorCode::Busy
    })
}

/// A place under a key's count of signed answers ([`SIGNS_PER_KEY`] in any [`SIGN_WINDOW`],
/// ruling Z22), taken and counted under the counter's one lock (ruling Z28), so concurrent
/// requests cannot pass the count while signatures are on their way. Dropped without
/// [`Reservation::keep`], it is given back: a refusal, an error, or a signer that returned no
/// signature uses no place (ruling Z24).
struct Reservation {
    signs: Arc<WindowCounter<i64>>,
    key_id: i64,
    at: Instant,
    kept: AtomicBool,
}

impl Reservation {
    /// The key's next place at `now`, or `None` (logged) when it has none left: the answer is
    /// then `busy` and the signer is not asked.
    fn take(signs: &Arc<WindowCounter<i64>>, key_id: i64, now: Instant) -> Option<Reservation> {
        if signs.allow(key_id, now) {
            Some(Reservation {
                signs: Arc::clone(signs),
                key_id,
                at: now,
                kept: AtomicBool::new(false),
            })
        } else {
            tracing::warn!(
                result = "busy",
                "the key is over its hourly count of signed answers"
            );
            None
        }
    }

    /// Keeps the place: a signature came back.
    fn keep(&self) {
        self.kept.store(true, Ordering::SeqCst);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.kept.load(Ordering::SeqCst) {
            self.signs.release(self.key_id, self.at);
        }
    }
}

/// The API's signer for one request: a signature the signer returns keeps the request's place
/// under the key's count, also one whose verification then fails, since the signer's cap was
/// spent (ruling Z24).
struct ReservedSigner {
    signer: Arc<dyn Signer>,
    place: Reservation,
}

impl Signer for ReservedSigner {
    fn sign(&self, payload: &[u8]) -> Result<[u8; 64], SignerError> {
        let signature = self.signer.sign(payload)?;
        self.place.keep();
        Ok(signature)
    }
}

/// Runs `f` with the signer and the public key of `kid` 1 on a blocking thread, outside any
/// database lock; a failure is logged and answered `busy` (rulings L11, Z21). `place` is the
/// request's reserved place under the key's count: kept if the signer returns a signature,
/// given back otherwise ([`ReservedSigner`]).
async fn signed<F>(
    state: &AppState,
    place: Reservation,
    what: &'static str,
    f: F,
) -> Result<String, ErrorCode>
where
    F: FnOnce(&dyn Signer, &[u8; 32]) -> Result<String, IssueError> + Send + 'static,
{
    let signer = ReservedSigner {
        signer: Arc::clone(&state.licence.signer),
        place,
    };
    let public_key = state.config.licence_public_key;
    match tokio::task::spawn_blocking(move || f(&signer, &public_key)).await {
        Ok(Ok(text)) => Ok(text),
        Ok(Err(error)) => {
            tracing::error!(%error, "cannot sign the {what}");
            Err(ErrorCode::Busy)
        }
        Err(error) => {
            tracing::error!(%error, "the {what}'s signing task failed");
            Err(ErrorCode::Busy)
        }
    }
}
