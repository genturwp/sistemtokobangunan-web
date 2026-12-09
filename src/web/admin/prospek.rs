//! *Prospek* (RFC-0008 §5; ADR-0126 §3–§5): the lead list with its filters, one lead's page
//! with its status and notes, 'Chat WhatsApp' with the message of the lead's stage, 'Hapus data',
//! and the message templates at `/admin/prospek/pesan`.
//!
//! The admin log gets `prospek_ubah` (the status before and after and `notes_changed`),
//! `prospek_hapus` (`lead #<id> (dibuat <created_at>)` only) and `pesan_ubah` (the stage and the text before and
//! after); never a lead's name, number, email or notes (ruling W9). Server log lines carry ids
//! only.

use askama::Template;
use axum::Form;
use axum::extract::rejection::{FormRejection, PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::json;

use super::rilis::shown_time;
use super::{AdminSession, admin_page, check_csrf};
use crate::auth::session::Session;
use crate::auth::{log, stored_time};
use crate::prospek::{
    self, Filter, Kind, MAX_NOTES_CHARS, MAX_QUERY_CHARS, MAX_TEMPLATE_CHARS, Row, STAGES,
    STATUSES, StatusFilter, UNKNOWN_PLACEHOLDER,
};
use crate::web::AppState;
use crate::web::pages::not_found;

/// The list's address.
pub const PATH: &str = "/admin/prospek";

/// The message templates' address.
pub const PESAN_PATH: &str = "/admin/prospek/pesan";

/// The days-left column's heading (global constraints).
pub const DAYS_LEFT_HEADING: &str = "Sisa trial (perkiraan)";

const BAD_STATUS: &str = "Pilih status dari daftar.";
const LONG_NOTES: &str = "Catatan paling banyak 2.000 karakter.";
const NOT_CONFIRMED: &str = "Data belum dihapus: tekan 'Ya, hapus data' untuk menghapusnya.";

/// One lead as the list and its page show it.
pub struct LeadView {
    pub id: i64,
    pub name: String,
    pub store: String,
    pub whatsapp: String,
    pub email: Option<String>,
    /// `utm_source` and affiliate code, when there are any.
    pub source: Option<String>,
    pub status: String,
    pub status_label: &'static str,
    pub notes: String,
    /// The last sign-up, as a date.
    pub signup: String,
    /// The last download, as a date.
    pub download: Option<String>,
    /// The days-left cell: `8 hari`, `Selesai` or `Belum unduh`.
    pub days: String,
    /// `hari ke-7` under a running trial's days.
    pub day_note: Option<String>,
    /// Three days or fewer left: shown in bold as well as by the number.
    pub ending: bool,
    /// The label of the message stage.
    pub stage_label: &'static str,
    /// The filled message.
    pub message: String,
    /// The `wa.me` link with the message.
    pub chat_link: String,
}

/// A stored time as a date in Jakarta time, `9 Des 2026`.
fn shown_date(stored: &str) -> String {
    shown_time(stored)
        .splitn(4, ' ')
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
}

/// `row` for the pages, with the message from `templates` (`(stage, text)`).
fn view(row: Row, templates: &[(String, String)]) -> LeadView {
    let stage = row.stage();
    let template = templates
        .iter()
        .find(|(known, _)| known == stage)
        .map_or("", |(_, text)| text.as_str());
    let days_left = row.days_left();
    let message = prospek::fill(template, &row.name, &row.store_name, days_left);
    let (days, day_note, ending) = match (row.trial_day, days_left) {
        (Some(day), Some(left)) if left > 0 => (
            format!("{left} hari"),
            Some(format!("hari ke-{day}")),
            left <= 3,
        ),
        (Some(_), _) => ("Selesai".to_owned(), None, false),
        _ => ("Belum unduh".to_owned(), None, false),
    };
    let source = match (&row.source, &row.affiliate_code) {
        (Some(source), Some(code)) => Some(format!("{source}, afiliasi {code}")),
        (Some(source), None) => Some(source.clone()),
        (None, Some(code)) => Some(format!("afiliasi {code}")),
        (None, None) => None,
    };
    LeadView {
        id: row.id,
        chat_link: prospek::wa_link(&row.whatsapp, &message),
        message,
        stage_label: prospek::stage_label(stage),
        status_label: prospek::status_label(&row.status),
        signup: shown_date(&row.last_signup_at),
        download: row.last_download_at.as_deref().map(shown_date),
        name: row.name,
        store: row.store_name,
        whatsapp: row.whatsapp,
        email: row.email,
        source,
        status: row.status,
        notes: row.notes,
        days,
        day_note,
        ending,
    }
}

/// A choice in a `<select>`.
pub struct Choice {
    pub value: &'static str,
    pub label: &'static str,
}

/// The status filter's choices.
fn status_filter_choices() -> Vec<Choice> {
    let mut choices = vec![
        Choice {
            value: "aktif",
            label: "Aktif (baru, dihubungi, demo)",
        },
        Choice {
            value: "semua",
            label: "Semua status",
        },
    ];
    choices.extend(status_choices());
    choices
}

/// The statuses a lead can be given.
fn status_choices() -> Vec<Choice> {
    STATUSES
        .into_iter()
        .map(|value| Choice {
            value,
            label: prospek::status_label(value),
        })
        .collect()
}

/// The list page.
#[derive(Template)]
#[template(path = "admin/prospek.html")]
pub struct ProspekTemplate {
    pub csrf: String,
    pub trial: bool,
    pub jenis: &'static str,
    pub status: &'static str,
    pub q: String,
    pub statuses: Vec<Choice>,
    pub leads: Vec<LeadView>,
    /// A filter other than the default is in force.
    pub filtered: bool,
    pub done: Option<&'static str>,
    pub days_heading: &'static str,
}

/// The list's address query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ListQuery {
    pub jenis: String,
    pub status: String,
    pub q: String,
    pub selesai: String,
}

/// `GET /admin/prospek`.
pub async fn page(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let query = query.map(|Query(query)| query).unwrap_or_default();
    let filter = Filter {
        jenis: Kind::from_code(&query.jenis).unwrap_or(Kind::Trial),
        status: StatusFilter::from_code(&query.status),
        q: query.q.trim().chars().take(MAX_QUERY_CHARS).collect(),
    };
    let done = match query.selesai.as_str() {
        "hapus" => Some("Data prospek dihapus."),
        _ => None,
    };
    let now = state.clock.now_utc();
    let lookup = filter.clone();
    let result = state
        .db
        .call(move |conn| {
            Ok((
                prospek::list(conn, &lookup, now)?,
                prospek::templates(conn)?,
            ))
        })
        .await;
    let (rows, templates) = match result {
        Ok(found) => found,
        Err(error) => {
            tracing::error!(%error, "cannot list the leads");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    admin_page(ProspekTemplate {
        csrf: session.csrf,
        trial: filter.jenis == Kind::Trial,
        jenis: filter.jenis.code(),
        status: filter.status.code(),
        filtered: filter.status != StatusFilter::Aktif || !filter.q.is_empty(),
        q: filter.q,
        statuses: status_filter_choices(),
        leads: rows.into_iter().map(|row| view(row, &templates)).collect(),
        done,
        days_heading: DAYS_LEFT_HEADING,
    })
}

/// One lead's page.
#[derive(Template)]
#[template(path = "admin/prospek_detail.html")]
pub struct DetailTemplate {
    pub csrf: String,
    pub lead: LeadView,
    pub trial: bool,
    /// The full times, in Jakarta time.
    pub created: String,
    pub signup_full: String,
    pub download_full: Option<String>,
    pub statuses: Vec<Choice>,
    /// The form's values (the stored ones, or the refused post's).
    pub form_status: String,
    pub form_notes: String,
    pub error: Option<FormError>,
    pub done: Option<&'static str>,
    pub max_notes: usize,
}

impl DetailTemplate {
    /// Whether the error is about `field` (`status`, `notes` or `hapus`).
    pub fn invalid(&self, field: &str) -> bool {
        self.error.is_some_and(|error| error.field == field)
    }
}

/// A refused post, with the field it is about.
#[derive(Debug, Clone, Copy)]
pub struct FormError {
    pub field: &'static str,
    pub message: &'static str,
}

/// `?selesai=` on a lead's page.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct DetailQuery {
    pub selesai: String,
}

/// The form values and outcome a lead's page shows.
#[derive(Default)]
struct DetailExtra {
    form: Option<(String, String)>,
    error: Option<FormError>,
    done: Option<&'static str>,
}

/// Renders lead `id`'s page (404 when it is gone), answered with `status`.
async fn render_detail(
    state: &AppState,
    session: Session,
    id: i64,
    extra: DetailExtra,
    status: StatusCode,
) -> Response {
    let now = state.clock.now_utc();
    let result = state
        .db
        .call(move |conn| Ok((prospek::find(conn, id, now)?, prospek::templates(conn)?)))
        .await;
    let (row, templates) = match result {
        Ok((Some(row), templates)) => (row, templates),
        Ok((None, _)) => return not_found().await,
        Err(error) => {
            tracing::error!(%error, lead_id = id, "cannot read the lead");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let created = shown_time(&row.created_at);
    let signup_full = shown_time(&row.last_signup_at);
    let download_full = row.last_download_at.as_deref().map(shown_time);
    let trial = row.kind == Kind::Trial;
    let (form_status, form_notes) = extra
        .form
        .unwrap_or_else(|| (row.status.clone(), row.notes.clone()));
    let mut response = admin_page(DetailTemplate {
        csrf: session.csrf,
        lead: view(row, &templates),
        trial,
        created,
        signup_full,
        download_full,
        statuses: status_choices(),
        form_status,
        form_notes,
        error: extra.error,
        done: extra.done,
        max_notes: MAX_NOTES_CHARS,
    });
    if response.status() == StatusCode::OK {
        *response.status_mut() = status;
    }
    response
}

/// The lead id of an address; anything that is not a number is 404.
type LeadId = Result<Path<i64>, PathRejection>;

/// `GET /admin/prospek/{id}`.
pub async fn detail(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    id: LeadId,
    query: Result<Query<DetailQuery>, QueryRejection>,
) -> Response {
    let Ok(Path(id)) = id else {
        return not_found().await;
    };
    let done = match query.map(|Query(query)| query.selesai).as_deref() {
        Ok("ubah") => Some("Perubahan disimpan."),
        _ => None,
    };
    render_detail(
        &state,
        session,
        id,
        DetailExtra {
            done,
            ..DetailExtra::default()
        },
        StatusCode::OK,
    )
    .await
}

/// The edit form as posted.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct EditForm {
    pub csrf: String,
    pub status: String,
    pub notes: String,
}

/// Whether the posted CSRF token is the session's; logs a refusal.
fn csrf_ok(session: &Session, posted: &str) -> bool {
    let ok = check_csrf(session, posted);
    if !ok {
        tracing::warn!(
            user_id = session.user_id,
            "admin POST without its CSRF token"
        );
    }
    ok
}

/// Notes as stored: line breaks as `\n`, no whitespace around.
fn clean_text(text: &str) -> String {
    text.replace("\r\n", "\n").trim().to_owned()
}

/// `POST /admin/prospek/{id}`: saves the status and notes.
pub async fn save(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    id: LeadId,
    form: Result<Form<EditForm>, FormRejection>,
) -> Response {
    let form = form.map(|Form(form)| form).unwrap_or_default();
    if !csrf_ok(&session, &form.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(Path(id)) = id else {
        return not_found().await;
    };
    let notes = clean_text(&form.notes);
    let refused = |field, message| DetailExtra {
        form: Some((form.status.clone(), notes.clone())),
        error: Some(FormError { field, message }),
        done: None,
    };
    let Some(status) = prospek::known_status(&form.status) else {
        let extra = refused("status", BAD_STATUS);
        return render_detail(&state, session, id, extra, StatusCode::UNPROCESSABLE_ENTITY).await;
    };
    if notes.chars().count() > MAX_NOTES_CHARS {
        let extra = refused("notes", LONG_NOTES);
        return render_detail(&state, session, id, extra, StatusCode::UNPROCESSABLE_ENTITY).await;
    }

    let now = state.clock.now_utc();
    let user_id = session.user_id;
    let result = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(updated) = prospek::update(&tx, id, status, &notes, now)? else {
                return Ok(false);
            };
            if updated.old_status != status || updated.notes_changed {
                log::write(
                    &tx,
                    &stored_time(now)?,
                    Some(user_id),
                    "prospek_ubah",
                    &prospek::log_subject(id, &updated.created_at),
                    Some(&json!({ "status": updated.old_status })),
                    Some(&json!({ "notes_changed": updated.notes_changed, "status": status })),
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
        .await;
    match result {
        Ok(true) => {
            tracing::info!(user_id, lead_id = id, "lead updated");
            Redirect::to(&format!("{PATH}/{id}?selesai=ubah")).into_response()
        }
        Ok(false) => not_found().await,
        Err(error) => {
            tracing::error!(%error, lead_id = id, "cannot update the lead");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The 'Hapus data' form as posted.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct HapusForm {
    pub csrf: String,
    /// `ya` from the confirmation's button.
    pub yakin: String,
}

/// `POST /admin/prospek/{id}/hapus`: deletes the lead and its download tokens, on request
/// (ADR-0126 §5). The log keeps only `lead #<id> (dibuat <created_at>)`.
pub async fn hapus(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    id: LeadId,
    form: Result<Form<HapusForm>, FormRejection>,
) -> Response {
    let form = form.map(|Form(form)| form).unwrap_or_default();
    if !csrf_ok(&session, &form.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(Path(id)) = id else {
        return not_found().await;
    };
    if form.yakin != "ya" {
        let extra = DetailExtra {
            error: Some(FormError {
                field: "hapus",
                message: NOT_CONFIRMED,
            }),
            ..DetailExtra::default()
        };
        return render_detail(&state, session, id, extra, StatusCode::UNPROCESSABLE_ENTITY).await;
    }
    let now = state.clock.now_utc();
    let user_id = session.user_id;
    let result = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(created_at) = prospek::delete(&tx, id)? else {
                return Ok(false);
            };
            log::write(
                &tx,
                &stored_time(now)?,
                Some(user_id),
                "prospek_hapus",
                &prospek::log_subject(id, &created_at),
                None,
                None,
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await;
    match result {
        Ok(true) => {
            tracing::info!(user_id, lead_id = id, "lead deleted on request");
            Redirect::to(&format!("{PATH}?selesai=hapus")).into_response()
        }
        Ok(false) => not_found().await,
        Err(error) => {
            tracing::error!(%error, lead_id = id, "cannot delete the lead");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// One stage's template on the templates page.
pub struct StageView {
    pub stage: &'static str,
    pub label: &'static str,
    /// When the stage's message is used.
    pub when: &'static str,
    pub text: String,
    pub error: Option<&'static str>,
}

/// When each stage's message is used (ruling W11).
fn stage_when(stage: &str) -> &'static str {
    match stage {
        "hari_1" => "Hari 1–2 sejak unduhan terakhir, dan prospek yang belum mengunduh.",
        "hari_3" => "Hari 3–6 sejak unduhan terakhir.",
        "hari_7" => "Hari 7–11 sejak unduhan terakhir.",
        "hari_12" => "Hari 12–13 sejak unduhan terakhir.",
        "hari_14" => "Hari 14, hari terakhir trial.",
        "setelah" => "Mulai hari 15, setelah trial selesai.",
        "waitlist" => "Prospek dari daftar tunggu.",
        _ => "",
    }
}

/// The templates page.
#[derive(Template)]
#[template(path = "admin/pesan.html")]
pub struct PesanTemplate {
    pub csrf: String,
    pub stages: Vec<StageView>,
    pub done: Option<String>,
    pub placeholders: &'static str,
    pub max_chars: usize,
}

/// `?selesai=<stage>` after a save.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PesanQuery {
    pub selesai: String,
}

/// Renders the templates page; `refused` keeps a refused post's stage, text and message.
async fn render_pesan(
    state: &AppState,
    session: Session,
    done: Option<String>,
    refused: Option<(&'static str, String, &'static str)>,
    status: StatusCode,
) -> Response {
    let templates = match state.db.call(|conn| prospek::templates(conn)).await {
        Ok(templates) => templates,
        Err(error) => {
            tracing::error!(%error, "cannot read the message templates");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let stages = STAGES
        .into_iter()
        .map(|stage| {
            let stored = templates
                .iter()
                .find(|(known, _)| known == stage)
                .map(|(_, text)| text.clone())
                .unwrap_or_default();
            let (text, error) = match &refused {
                Some((refused_stage, text, message)) if *refused_stage == stage => {
                    (text.clone(), Some(*message))
                }
                _ => (stored, None),
            };
            StageView {
                stage,
                label: prospek::stage_label(stage),
                when: stage_when(stage),
                text,
                error,
            }
        })
        .collect();
    let mut response = admin_page(PesanTemplate {
        csrf: session.csrf,
        stages,
        done,
        placeholders: UNKNOWN_PLACEHOLDER,
        max_chars: MAX_TEMPLATE_CHARS,
    });
    if response.status() == StatusCode::OK {
        *response.status_mut() = status;
    }
    response
}

/// `GET /admin/prospek/pesan`.
pub async fn pesan(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    query: Result<Query<PesanQuery>, QueryRejection>,
) -> Response {
    let done = query
        .ok()
        .and_then(|Query(query)| prospek::known_stage(&query.selesai))
        .map(|stage| format!("Pesan {} disimpan.", prospek::stage_label(stage)));
    render_pesan(&state, session, done, None, StatusCode::OK).await
}

/// The template form as posted.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PesanForm {
    pub csrf: String,
    pub stage: String,
    pub text: String,
}

/// `POST /admin/prospek/pesan`: replaces one stage's text, if it passes
/// [`prospek::check_template`].
pub async fn pesan_save(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    form: Result<Form<PesanForm>, FormRejection>,
) -> Response {
    let form = form.map(|Form(form)| form).unwrap_or_default();
    if !csrf_ok(&session, &form.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(stage) = prospek::known_stage(&form.stage) else {
        return not_found().await;
    };
    let text = clean_text(&form.text);
    if let Err(message) = prospek::check_template(&text) {
        let refused = Some((stage, text, message));
        return render_pesan(
            &state,
            session,
            None,
            refused,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    }
    let now = state.clock.now_utc();
    let user_id = session.user_id;
    let result = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(before) = prospek::set_template(&tx, stage, &text, now)? else {
                return Ok(());
            };
            if before != text {
                log::write(
                    &tx,
                    &stored_time(now)?,
                    Some(user_id),
                    "pesan_ubah",
                    &format!("message_template {stage}"),
                    Some(&json!({ "text": before })),
                    Some(&json!({ "text": text })),
                )?;
            }
            tx.commit()
        })
        .await;
    match result {
        Ok(()) => {
            tracing::info!(user_id, stage, "message template saved");
            Redirect::to(&format!("{PESAN_PATH}?selesai={stage}#{stage}")).into_response()
        }
        Err(error) => {
            tracing::error!(%error, stage, "cannot save the message template");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
