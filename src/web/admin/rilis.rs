//! *Rilis* (RFC-0008 §3, ADR-0125): upload a signed installer, move it between *Draf*,
//! *Pilot* and *Publik*, take it back ('Tarik') and delete a *Draf* ('Hapus').
//!
//! The upload is streamed to `release-upload-<random>.part` in `STB_RELEASES_DIR`, counted and
//! hashed as it arrives, never held in memory; it must start with `MZ` and stay within
//! [`MAX_BYTES`]. Only after the row is stored is it renamed `release-<id>.exe`, inside the
//! row's transaction. Every failure removes the part file ([`PartFile`]).
//!
//! Every change writes an `admin_log` row (`rilis_unggah`, `rilis_pilot`, `rilis_publik`,
//! `rilis_tarik`, `rilis_hapus`). The pilot code is shown once, in the answer to 'Jadikan
//! Pilot' (ruling W3), and stored only as its SHA-256; it is never logged.

use std::path::{Path, PathBuf};

use askama::Template;
use axum::Form;
use axum::extract::multipart::{Field, MultipartError, MultipartRejection};
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Multipart, Path as UrlPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use rusqlite::{Connection, TransactionBehavior};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};
use tokio::io::AsyncWriteExt;

use super::signin::CsrfPost;
use super::{AdminSession, admin_page, check_csrf};
use crate::auth::session::{Session, random_hex, sha256_hex};
use crate::auth::{log, stored_time};
use crate::release::{self, MAX_BYTES, MAX_NOTES_CHARS, Release, State as RState, Step};
use crate::web::AppState;
use crate::web::pages::not_found;

/// The page's address.
pub const PATH: &str = "/admin/rilis";

/// The body limit of the upload route: the installer plus room for the other fields and the
/// multipart framing.
pub const BODY_LIMIT: usize = MAX_BYTES as usize + 64 * 1024;

/// Upload too large (global constraints).
pub const TOO_LARGE: &str = "File lebih dari 25 MB.";
/// Not a Windows program (global constraints).
pub const NOT_EXE: &str = "File bukan program Windows (.exe).";
/// The upload form's note (ADR-0125 §5).
pub const SIGNED_ONLY: &str = "Unggah hanya installer yang sudah ditandatangani (code signing).";
/// Under the pilot address (ruling W3).
pub const PILOT_NOTE: &str = "Simpan alamat ini. Alamat hanya ditampilkan sekali.";
/// Next to [`PILOT_NOTE`]: a reload posts again and makes a new code, so the address just sent
/// to the stores would stop without a word.
pub const NO_RELOAD: &str = "Jangan muat ulang halaman ini.";

const BAD_VERSION: &str =
    "Versi harus seperti 1.0.0 atau 1.0.0-beta.1 (paling banyak 32 karakter).";
const DUPLICATE_VERSION: &str = "Versi ini sudah ada.";
const LONG_NOTES: &str = "Catatan rilis paling banyak 2.000 karakter.";
const NO_FILE: &str = "Pilih file installer (.exe).";
const BAD_FORM: &str = "Unggahan tidak terbaca. Coba lagi.";

/// The most bytes read from a text field of the upload form. Notes are at most
/// [`MAX_NOTES_CHARS`] characters of up to 4 bytes each.
const MAX_TEXT_BYTES: usize = 4 * MAX_NOTES_CHARS + 64;

/// Random bytes in a part file's name.
const PART_NAME_BYTES: usize = 16;

/// Which field an upload error belongs to, for `aria-invalid` and the focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadField {
    Version,
    Notes,
    File,
}

/// An upload refused with a message shown above the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormError {
    pub field: UploadField,
    pub message: &'static str,
}

/// One release as *Rilis* lists it.
pub struct ReleaseView {
    pub id: i64,
    pub version: String,
    pub notes: String,
    pub state: RState,
    pub size: String,
    pub sha256: String,
    pub uploaded: String,
    pub changed: String,
    pub downloads: i64,
}

/// The pilot address shown once, after 'Jadikan Pilot' or 'Alamat baru'.
pub struct PilotView {
    pub version: String,
    pub address: String,
}

/// The *Rilis* page.
#[derive(Template)]
#[template(path = "admin/rilis.html")]
pub struct RilisTemplate {
    pub csrf: String,
    pub releases: Vec<ReleaseView>,
    /// The upload form's values, kept after a refusal.
    pub version: String,
    pub notes: String,
    pub error: Option<FormError>,
    /// A refused state change, shown above the list.
    pub refusal: Option<&'static str>,
    /// What the last change did.
    pub done: Option<&'static str>,
    pub pilot: Option<PilotView>,
    /// The versions now *Pilot* and *Publik*, for the confirmations of a replacement.
    pub pilot_version: Option<String>,
    pub publik_version: Option<String>,
    pub signed_only: &'static str,
    pub pilot_note: &'static str,
    pub no_reload: &'static str,
    pub max_notes: usize,
}

impl RilisTemplate {
    /// Whether the upload error is about `field` (`version`, `notes` or `file`).
    pub fn invalid(&self, field: &str) -> bool {
        self.error.is_some_and(|error| error.field.name() == field)
    }
}

impl UploadField {
    /// The form field's name.
    pub fn name(self) -> &'static str {
        match self {
            UploadField::Version => "version",
            UploadField::Notes => "notes",
            UploadField::File => "file",
        }
    }
}

/// `?selesai=` after a change.
#[derive(Debug, Default, Deserialize)]
pub struct RilisQuery {
    pub selesai: Option<String>,
}

/// The message for `?selesai=<key>`; unknown keys show nothing.
fn done_message(key: &str) -> Option<&'static str> {
    match key {
        "unggah" => Some("Installer diunggah sebagai Draf."),
        "publik" => Some("Rilis sekarang Publik: beranda menawarkan Coba Gratis."),
        "tarik" => Some("Rilis ditarik ke Draf."),
        "hapus" => Some("Rilis dan file installernya dihapus."),
        _ => None,
    }
}

/// `GET /admin/rilis`.
pub async fn page(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    query: Result<Query<RilisQuery>, QueryRejection>,
) -> Response {
    let done = query
        .ok()
        .and_then(|Query(query)| query.selesai)
        .and_then(|key| done_message(&key));
    render(
        &state,
        session,
        Extra {
            done,
            ..Extra::default()
        },
        StatusCode::OK,
    )
    .await
}

/// What a page shows besides the list.
#[derive(Default)]
struct Extra {
    version: String,
    notes: String,
    error: Option<FormError>,
    refusal: Option<&'static str>,
    done: Option<&'static str>,
    pilot: Option<PilotView>,
}

/// Renders *Rilis* with the current list, answered with `status`.
async fn render(state: &AppState, session: Session, extra: Extra, status: StatusCode) -> Response {
    let releases = match state.db.call(|conn| release::list(conn)).await {
        Ok(releases) => releases,
        Err(error) => {
            tracing::error!(%error, "cannot list the releases");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let holder = |state: RState| {
        releases
            .iter()
            .find(|release| release.state == state)
            .map(|release| release.version.clone())
    };
    let (pilot_version, publik_version) = (holder(RState::Pilot), holder(RState::Publik));
    let mut response = admin_page(RilisTemplate {
        csrf: session.csrf,
        releases: releases.into_iter().map(view).collect(),
        pilot_version,
        publik_version,
        version: extra.version,
        notes: extra.notes,
        error: extra.error,
        refusal: extra.refusal,
        done: extra.done,
        pilot: extra.pilot,
        signed_only: SIGNED_ONLY,
        pilot_note: PILOT_NOTE,
        no_reload: NO_RELOAD,
        max_notes: MAX_NOTES_CHARS,
    });
    if response.status() == StatusCode::OK {
        *response.status_mut() = status;
    }
    response
}

fn view(release: Release) -> ReleaseView {
    ReleaseView {
        id: release.id,
        size: shown_size(release.size_bytes),
        uploaded: shown_time(&release.uploaded_at),
        changed: shown_time(&release.state_changed_at),
        version: release.version,
        notes: release.notes,
        state: release.state,
        sha256: release.sha256,
        downloads: release.downloads,
    }
}

/// A size as `12,3 MB` (MiB, one decimal, rounded half up) or `512 KB` below 1 MiB.
fn shown_size(bytes: i64) -> String {
    const MIB: i64 = 1024 * 1024;
    if bytes < MIB {
        return format!("{} KB", (bytes + 512) / 1024);
    }
    let tenths = (bytes * 10 + MIB / 2) / MIB;
    format!("{},{} MB", tenths / 10, tenths % 10)
}

/// A stored time in Jakarta time (WIB), `9 Des 2026 10.04 WIB`; the stored text if unreadable.
pub(super) fn shown_time(stored: &str) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des",
    ];
    let Ok(at) = OffsetDateTime::parse(stored, &Rfc3339) else {
        return stored.to_owned();
    };
    let Ok(wib) = UtcOffset::from_hms(7, 0, 0) else {
        return stored.to_owned();
    };
    let at = at.to_offset(wib);
    format!(
        "{} {} {} {:02}.{:02} WIB",
        at.day(),
        MONTHS[usize::from(u8::from(at.month())) - 1],
        at.year(),
        at.hour(),
        at.minute()
    )
}

/// The admin log's subject for a release.
fn subject(id: i64, version: &str) -> String {
    format!("release #{id} {version}")
}

/// A part file that is removed when dropped, unless [`PartFile::keep`] was called: every
/// failure path, an early return, a panic or a dropped request removes it.
struct PartFile {
    path: PathBuf,
    armed: bool,
}

impl PartFile {
    fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if self.armed
            && let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::error!(%error, path = %self.path.display(), "cannot remove an upload's part file");
        }
    }
}

/// An installer received into a part file.
struct Received {
    part: PartFile,
    size: u64,
    sha256: String,
}

/// Why an upload stopped.
enum Refused {
    /// No session CSRF token before the file, or a wrong one: 403.
    Forbidden,
    /// Shown with the form, answered with the status.
    Form(FormError, StatusCode),
    /// Logged; 500.
    Internal,
}

impl From<MultipartError> for Refused {
    fn from(error: MultipartError) -> Refused {
        // Over the route's body limit the stream fails with 413.
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            too_large()
        } else {
            tracing::warn!(status = %error.status(), "the upload could not be read");
            Refused::Form(
                FormError {
                    field: UploadField::File,
                    message: BAD_FORM,
                },
                StatusCode::BAD_REQUEST,
            )
        }
    }
}

fn too_large() -> Refused {
    Refused::Form(
        FormError {
            field: UploadField::File,
            message: TOO_LARGE,
        },
        StatusCode::PAYLOAD_TOO_LARGE,
    )
}

fn invalid(field: UploadField, message: &'static str) -> Refused {
    Refused::Form(
        FormError { field, message },
        StatusCode::UNPROCESSABLE_ENTITY,
    )
}

/// A text field, at most [`MAX_TEXT_BYTES`] bytes of UTF-8; anything else is refused with
/// `refused`, after reading no more than that.
async fn read_text(field: &mut Field<'_>, refused: fn() -> Refused) -> Result<String, Refused> {
    let mut bytes = Vec::new();
    while let Some(chunk) = field.chunk().await? {
        if bytes.len() + chunk.len() > MAX_TEXT_BYTES {
            return Err(refused());
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| refused())
}

/// Streams the file field to a new part file in `dir`, counting and hashing as it goes.
async fn receive(field: &mut Field<'_>, dir: &Path) -> Result<Received, Refused> {
    let name = random_hex(PART_NAME_BYTES).map_err(|error| {
        tracing::error!(%error, "no random bytes for the part file's name");
        Refused::Internal
    })?;
    let part = PartFile {
        path: dir.join(format!("release-upload-{name}.part")),
        armed: true,
    };
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part.path)
        .await
        .map_err(|error| {
            tracing::error!(%error, dir = %dir.display(), "cannot create the upload's part file");
            Refused::Internal
        })?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut head: Vec<u8> = Vec::with_capacity(2);
    while let Some(chunk) = field.chunk().await? {
        size += chunk.len() as u64;
        if size > MAX_BYTES {
            return Err(too_large());
        }
        if head.len() < 2 {
            let wanted = (2 - head.len()).min(chunk.len());
            head.extend_from_slice(&chunk[..wanted]);
            if head.len() == 2 && head != b"MZ" {
                return Err(invalid(UploadField::File, NOT_EXE));
            }
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(write_failed)?;
    }
    // A browser sends an empty file part when no file was chosen.
    if size == 0 {
        return Err(invalid(UploadField::File, NO_FILE));
    }
    if head != b"MZ" {
        return Err(invalid(UploadField::File, NOT_EXE));
    }
    file.sync_all().await.map_err(write_failed)?;
    drop(file);
    let sha256 = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(Received { part, size, sha256 })
}

fn write_failed(error: std::io::Error) -> Refused {
    tracing::error!(%error, "cannot write the upload's part file");
    Refused::Internal
}

/// `POST /admin/rilis` (multipart: `csrf`, `version`, `notes`, `file`, in that order): stores a
/// new *Draf*. The CSRF token must come before the file, and the version and notes are checked
/// before a byte of it is written, and again after the last field, so a value sent after the
/// file is checked too. A success answers 303 to *Rilis*; a refusal shows the form with the
/// message and leaves no file and no row.
pub async fn upload(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    multipart: Result<Multipart, MultipartRejection>,
) -> Response {
    let mut version = String::new();
    let mut notes = String::new();
    let result = match multipart {
        Ok(multipart) => {
            receive_upload(&state, &session, multipart, &mut version, &mut notes).await
        }
        Err(_) => Err(invalid(UploadField::File, BAD_FORM)),
    };
    let received = match result {
        Ok(received) => received,
        Err(refused) => return refuse(&state, session, refused, version, notes).await,
    };

    let now = state.clock.now_utc();
    let user_id = session.user_id;
    let dir = state.config.releases_dir.clone();
    let part_path = received.part.path.clone();
    let (stored_version, stored_notes) = (version.clone(), notes.clone());
    let (size, sha256) = (received.size, received.sha256.clone());
    let outcome = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id = match release::insert(&tx, &stored_version, &stored_notes, size, &sha256, now)
            {
                Ok(id) => id,
                Err(error)
                    if error.sqlite_error_code()
                        == Some(rusqlite::ErrorCode::ConstraintViolation) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            };
            log::write(
                &tx,
                &stored_time(now)?,
                Some(user_id),
                "rilis_unggah",
                &subject(id, &stored_version),
                None,
                Some(&json!({ "state": "draf", "size_bytes": size, "sha256": sha256 })),
            )?;
            let target = release::file_path(&dir, id);
            std::fs::rename(&part_path, &target)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
            if let Err(error) = tx.commit() {
                let _ = std::fs::remove_file(&target);
                return Err(error);
            }
            Ok(Some(id))
        })
        .await;
    match outcome {
        Ok(Some(id)) => {
            received.part.keep();
            tracing::info!(user_id, release_id = id, "installer uploaded");
            Redirect::to(&format!("{PATH}?selesai=unggah")).into_response()
        }
        Ok(None) => {
            drop(received);
            refuse(
                &state,
                session,
                invalid(UploadField::Version, DUPLICATE_VERSION),
                version,
                notes,
            )
            .await
        }
        Err(error) => {
            drop(received);
            tracing::error!(%error, "cannot store the uploaded release");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Reads the upload's fields; returns the received installer.
async fn receive_upload(
    state: &AppState,
    session: &Session,
    mut multipart: Multipart,
    version: &mut String,
    notes: &mut String,
) -> Result<Received, Refused> {
    let mut csrf_ok = false;
    let mut received: Option<Received> = None;
    while let Some(mut field) = multipart.next_field().await? {
        match field.name() {
            Some("csrf") => {
                let posted = read_text(&mut field, || Refused::Forbidden).await?;
                csrf_ok = check_csrf(session, &posted);
                if !csrf_ok {
                    return Err(Refused::Forbidden);
                }
            }
            Some("version") => {
                let posted = read_text(&mut field, || invalid(UploadField::Version, BAD_VERSION));
                *version = posted.await?.trim().to_owned();
            }
            Some("notes") => {
                let posted = read_text(&mut field, || invalid(UploadField::Notes, LONG_NOTES));
                *notes = posted.await?.trim().to_owned();
            }
            Some("file") => {
                if !csrf_ok {
                    return Err(Refused::Forbidden);
                }
                if received.is_some() {
                    return Err(invalid(UploadField::File, BAD_FORM));
                }
                check_fields(state, version, notes).await?;
                received = Some(receive(&mut field, &state.config.releases_dir).await?);
            }
            // Anything else is ignored; the next `next_field` skips its body.
            _ => {}
        }
    }
    if !csrf_ok {
        return Err(Refused::Forbidden);
    }
    // A `version` or `notes` field after the file replaced the value checked before it; a
    // refusal here drops the part file.
    check_fields(state, version, notes).await?;
    received.ok_or_else(|| invalid(UploadField::File, NO_FILE))
}

/// The version's shape and uniqueness, and the notes' length.
async fn check_fields(state: &AppState, version: &str, notes: &str) -> Result<(), Refused> {
    if !release::valid_version(version) {
        return Err(invalid(UploadField::Version, BAD_VERSION));
    }
    if notes.chars().count() > MAX_NOTES_CHARS {
        return Err(invalid(UploadField::Notes, LONG_NOTES));
    }
    let lookup = version.to_owned();
    match state
        .db
        .call(move |conn| release::version_exists(conn, &lookup))
        .await
    {
        Ok(false) => Ok(()),
        Ok(true) => Err(invalid(UploadField::Version, DUPLICATE_VERSION)),
        Err(error) => {
            tracing::error!(%error, "cannot check the release version");
            Err(Refused::Internal)
        }
    }
}

/// The answer to a refused upload.
async fn refuse(
    state: &AppState,
    session: Session,
    refused: Refused,
    version: String,
    notes: String,
) -> Response {
    match refused {
        Refused::Forbidden => {
            tracing::warn!(
                user_id = session.user_id,
                "admin POST without its CSRF token"
            );
            StatusCode::FORBIDDEN.into_response()
        }
        Refused::Internal => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        Refused::Form(error, status) => {
            render(
                state,
                session,
                Extra {
                    version,
                    notes,
                    error: Some(error),
                    ..Extra::default()
                },
                status,
            )
            .await
        }
    }
}

/// The CSRF check of a state change; a refusal is logged (the caller answers 403).
fn csrf_ok(session: &Session, form: Result<Form<CsrfPost>, FormRejection>) -> bool {
    let posted = form.map(|Form(post)| post.csrf).unwrap_or_default();
    let ok = check_csrf(session, &posted);
    if !ok {
        tracing::warn!(
            user_id = session.user_id,
            "admin POST without its CSRF token"
        );
    }
    ok
}

/// A state change: the release's state before and after, and the release it replaced.
fn log_step(
    conn: &Connection,
    now: OffsetDateTime,
    user_id: i64,
    action: &str,
    before: &Release,
    after: RState,
    replaced: Option<&Release>,
) -> rusqlite::Result<()> {
    log::write(
        conn,
        &stored_time(now)?,
        Some(user_id),
        action,
        &subject(before.id, &before.version),
        Some(&json!({ "state": before.state.code() })),
        Some(&json!({
            "state": after.code(),
            "replaced": replaced.map(|other| subject(other.id, &other.version)),
        })),
    )
}

/// Runs one state change in one transaction with its admin log row; `None` after an error
/// (logged; the caller answers 500).
async fn change<F>(state: &AppState, session: &Session, action: &'static str, f: F) -> Option<Step>
where
    F: FnOnce(&rusqlite::Transaction<'_>, OffsetDateTime) -> rusqlite::Result<(Step, RState)>
        + Send
        + 'static,
{
    let now = state.clock.now_utc();
    let user_id = session.user_id;
    let result = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (step, after) = f(&tx, now)?;
            if let Step::Done { before, replaced } = &step {
                log_step(&tx, now, user_id, action, before, after, replaced.as_ref())?;
                tx.commit()?;
            }
            Ok(step)
        })
        .await;
    result
        .inspect_err(|error| tracing::error!(%error, action, "cannot change the release"))
        .ok()
}

/// The answer to a change that did nothing: 404 for an unknown release, else 409 with `message`.
async fn unchanged(
    state: &AppState,
    session: Session,
    step: &Step,
    message: &'static str,
) -> Response {
    match step {
        Step::Missing => not_found().await,
        _ => {
            render(
                state,
                session,
                Extra {
                    refusal: Some(message),
                    ..Extra::default()
                },
                StatusCode::CONFLICT,
            )
            .await
        }
    }
}

/// `POST /admin/rilis/{id}/pilot` ('Jadikan Pilot', or 'Alamat baru' on the *Pilot*): a new
/// pilot code; the page answers with its address, once.
pub async fn pilot(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    UrlPath(id): UrlPath<i64>,
    form: Result<Form<CsrfPost>, FormRejection>,
) -> Response {
    if !csrf_ok(&session, form) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let code = match release::new_pilot_code() {
        Ok(code) => code,
        Err(error) => {
            tracing::error!(%error, "no random bytes for the pilot code");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let code_sha256 = sha256_hex(&code);
    let step = match change(&state, &session, "rilis_pilot", move |tx, now| {
        Ok((
            release::make_pilot(tx, id, &code_sha256, now)?,
            RState::Pilot,
        ))
    })
    .await
    {
        Some(step) => step,
        None => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    match step {
        Step::Done { before, .. } => {
            tracing::info!(
                user_id = session.user_id,
                release_id = id,
                "release made pilot"
            );
            let address = format!("{}/coba-gratis/pilot/{code}", state.config.base_url);
            render(
                &state,
                session,
                Extra {
                    pilot: Some(PilotView {
                        version: before.version,
                        address,
                    }),
                    ..Extra::default()
                },
                StatusCode::OK,
            )
            .await
        }
        other => {
            unchanged(
                &state,
                session,
                &other,
                "Rilis Publik tidak bisa dijadikan Pilot. Tarik dulu rilis ini ke Draf.",
            )
            .await
        }
    }
}

/// `POST /admin/rilis/{id}/publik` ('Jadikan Publik').
pub async fn publik(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    UrlPath(id): UrlPath<i64>,
    form: Result<Form<CsrfPost>, FormRejection>,
) -> Response {
    if !csrf_ok(&session, form) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match change(&state, &session, "rilis_publik", move |tx, now| {
        Ok((release::make_publik(tx, id, now)?, RState::Publik))
    })
    .await
    {
        Some(Step::Done { .. }) => {
            tracing::info!(
                user_id = session.user_id,
                release_id = id,
                "release made public"
            );
            Redirect::to(&format!("{PATH}?selesai=publik")).into_response()
        }
        Some(step) => unchanged(&state, session, &step, "Rilis ini sudah Publik.").await,
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// `POST /admin/rilis/{id}/tarik` ('Tarik'): back to *Draf*.
pub async fn tarik(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    UrlPath(id): UrlPath<i64>,
    form: Result<Form<CsrfPost>, FormRejection>,
) -> Response {
    if !csrf_ok(&session, form) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match change(&state, &session, "rilis_tarik", move |tx, now| {
        Ok((release::withdraw(tx, id, now)?, RState::Draf))
    })
    .await
    {
        Some(Step::Done { .. }) => {
            tracing::info!(
                user_id = session.user_id,
                release_id = id,
                "release withdrawn"
            );
            Redirect::to(&format!("{PATH}?selesai=tarik")).into_response()
        }
        Some(step) => unchanged(&state, session, &step, "Rilis ini sudah Draf.").await,
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// What 'Hapus' found.
enum Deleted {
    Missing,
    NotDraf,
    Done,
}

/// `POST /admin/rilis/{id}/hapus` ('Hapus'): only a *Draf*; the row (with its tokens), the log
/// row and the file in one transaction. The file is removed before the commit, while the
/// database is locked, so an upload cannot take the id meanwhile; a file that cannot be removed
/// (other than one already gone) rolls the deletion back (500).
pub async fn hapus(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    UrlPath(id): UrlPath<i64>,
    form: Result<Form<CsrfPost>, FormRejection>,
) -> Response {
    if !csrf_ok(&session, form) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let now = state.clock.now_utc();
    let user_id = session.user_id;
    let dir = state.config.releases_dir.clone();
    let result = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(before) = release::get(&tx, id)? else {
                return Ok(Deleted::Missing);
            };
            if !release::delete_draf(&tx, id)? {
                return Ok(Deleted::NotDraf);
            }
            log::write(
                &tx,
                &stored_time(now)?,
                Some(user_id),
                "rilis_hapus",
                &subject(before.id, &before.version),
                Some(&json!({ "state": before.state.code(), "sha256": before.sha256 })),
                None,
            )?;
            // Dropping `tx` on an error rolls the deletion back.
            let path = release::file_path(&dir, before.id);
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::error!(%error, path = %path.display(), "cannot remove a deleted release's file");
                    return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(error)));
                }
            }
            tx.commit()?;
            Ok(Deleted::Done)
        })
        .await;
    match result {
        Ok(Deleted::Done) => {
            tracing::info!(user_id, release_id = id, "release deleted");
            Redirect::to(&format!("{PATH}?selesai=hapus")).into_response()
        }
        Ok(Deleted::Missing) => not_found().await,
        Ok(Deleted::NotDraf) => {
            render(
                &state,
                session,
                Extra {
                    refusal: Some(
                        "Hanya rilis Draf yang bisa dihapus. Tarik dulu rilis ini ke Draf.",
                    ),
                    ..Extra::default()
                },
                StatusCode::CONFLICT,
            )
            .await
        }
        Err(error) => {
            tracing::error!(%error, "cannot delete the release");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_shown_in_kb_or_mb() {
        assert_eq!(shown_size(0), "0 KB");
        assert_eq!(shown_size(2048), "2 KB");
        assert_eq!(shown_size(1024 * 1024), "1,0 MB");
        assert_eq!(shown_size(25 * 1024 * 1024), "25,0 MB");
        // 12.35 MiB rounds half up to 12.4.
        assert_eq!(shown_size(12 * 1024 * 1024 + 367_002), "12,4 MB");
    }

    #[test]
    fn times_are_shown_in_wib() {
        assert_eq!(shown_time("2026-12-09T03:04:05Z"), "9 Des 2026 10.04 WIB");
        assert_eq!(shown_time("2026-12-31T20:00:00Z"), "1 Jan 2027 03.00 WIB");
        assert_eq!(shown_time("bukan waktu"), "bukan waktu");
    }

    #[test]
    fn done_messages() {
        assert!(done_message("unggah").is_some());
        assert!(done_message("<script>").is_none());
    }
}
