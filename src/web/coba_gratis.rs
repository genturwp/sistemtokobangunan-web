//! *Coba Gratis* (RFC-0008 §4; ADR-0005, ADR-0126 §1–§2): the trial form on the public address
//! and on the pilot address, and the thank-you page with the one-time download button.
//!
//! - `/coba-gratis` opens only while a release is *Publik*; otherwise it sends the visitor to
//!   the home page's waitlist (`/#daftar`).
//! - `/coba-gratis/pilot/{code}` opens while that code belongs to the *Pilot* release
//!   (ADR-0125 §2); an unknown, replaced or withdrawn code is the not-found page. Its leads have
//!   the source `pilot`.
//! - A post is counted against the client address first (ruling W7: 10 in 10 minutes), then
//!   the honeypot is checked, then the fields. A valid post stores the `trial` lead and a
//!   download token for the release in one transaction and answers 303 to
//!   `/coba-gratis/terima-kasih?unduh=<token>`.
//! - The thank-you page shows the download button, the install steps and the system needs; it
//!   does not spend the token by itself (ruling W4).
//!
//! Nothing here logs lead data, the download token or the pilot code. The pages carrying a code
//! or a token in their address are sent with `Referrer-Policy: no-referrer` and
//! `Cache-Control: no-store`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use askama::Template;
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Extension, Form};
use rusqlite::TransactionBehavior;
use serde::Deserialize;

use super::AppState;
use super::pages::{HomeQuery, WaitlistForm, not_found, publik_open, render, visit_source};
use super::rate_limit::{bucket, client_ip};
use super::waitlist::{WaitlistPost, server_error, typed_form};
use crate::auth::session::sha256_hex;
use crate::lead::{self, WaitlistInput};
use crate::release::{self, PILOT_CODE_BYTES};

/// The public form's address.
pub const PATH: &str = "/coba-gratis";

/// The thank-you page's address; the token follows in `?unduh=`.
pub const THANKS_PATH: &str = "/coba-gratis/terima-kasih";

/// Where `/coba-gratis` sends a visitor while no release is *Publik*.
pub const WAITLIST_ANCHOR: &str = "/#daftar";

/// The `source` of a lead from the pilot address.
pub const PILOT_SOURCE: &str = "pilot";

/// Shown over the form while the client address is over the limit (ruling W7).
pub const THROTTLED: &str = "Terlalu banyak percobaan. Coba lagi nanti.";

/// The form page, public or pilot.
#[derive(Template)]
#[template(path = "coba_gratis.html")]
pub struct CobaGratisTemplate {
    pub base_url: String,
    pub whatsapp_number: String,
    /// Where the form posts: [`PATH`] or the pilot address.
    pub action: String,
    /// The pilot address: not indexed, no canonical link.
    pub pilot: bool,
    /// A message over the whole form (the rate limit).
    pub alert: Option<&'static str>,
    pub form: WaitlistForm,
}

/// The thank-you page with the download button.
#[derive(Template)]
#[template(path = "coba_gratis_thanks.html")]
pub struct ThanksTemplate {
    /// The download token, 64 lowercase hex characters.
    pub token: String,
    /// How long the token can be used.
    pub token_hours: i64,
    pub whatsapp_number: String,
}

/// Which release a form is for.
#[derive(Debug, Clone)]
enum Target {
    /// The *Publik* release.
    Publik,
    /// The *Pilot* release, by its code's SHA-256; the code itself stays in the address.
    Pilot { code: String, code_sha256: String },
}

impl Target {
    fn action(&self) -> String {
        match self {
            Target::Publik => PATH.to_owned(),
            Target::Pilot { code, .. } => format!("/coba-gratis/pilot/{code}"),
        }
    }

    fn is_pilot(&self) -> bool {
        matches!(self, Target::Pilot { .. })
    }

    /// The pilot target for `code`, if it has the shape of a pilot code (32 lowercase hex).
    fn pilot(code: String) -> Option<Target> {
        is_lower_hex(&code, 2 * PILOT_CODE_BYTES).then(|| Target::Pilot {
            code_sha256: sha256_hex(&code),
            code,
        })
    }

    /// The release this form is for right now, if it is still offered.
    fn release(&self, conn: &rusqlite::Connection) -> rusqlite::Result<Option<release::Release>> {
        match self {
            Target::Publik => release::publik(conn),
            Target::Pilot { code_sha256, .. } => release::pilot_by_code(conn, code_sha256),
        }
    }
}

/// Whether `text` is exactly `len` lowercase hex characters.
fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `GET /coba-gratis`: the form while a release is *Publik*, carrying the visit's
/// `utm_source`; otherwise 303 to the waitlist.
pub async fn page(
    State(state): State<AppState>,
    query: Result<Query<HomeQuery>, QueryRejection>,
) -> Response {
    if !publik_open(&state).await {
        return Redirect::to(WAITLIST_ANCHOR).into_response();
    }
    form_page(
        &state,
        &Target::Publik,
        None,
        WaitlistForm::empty(visit_source(query)),
        StatusCode::OK,
    )
}

/// `GET /coba-gratis/pilot/{code}`: the form while `code` is the *Pilot* release's; otherwise
/// the not-found page.
pub async fn pilot_page(State(state): State<AppState>, Path(code): Path<String>) -> Response {
    let Some(target) = Target::pilot(code) else {
        return not_found().await;
    };
    let lookup = target.clone();
    match state.db.call(move |conn| lookup.release(conn)).await {
        Ok(Some(_)) => form_page(
            &state,
            &target,
            None,
            WaitlistForm::empty(None),
            StatusCode::OK,
        ),
        Ok(None) => not_found().await,
        Err(error) => {
            tracing::error!(%error, "cannot read the pilot release");
            server_error()
        }
    }
}

/// `POST /coba-gratis`.
pub async fn submit(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    form: Result<Form<WaitlistPost>, FormRejection>,
) -> Response {
    if !publik_open(&state).await {
        return Redirect::to(WAITLIST_ANCHOR).into_response();
    }
    handle_post(&state, Target::Publik, peer, &headers, form).await
}

/// `POST /coba-gratis/pilot/{code}`.
pub async fn pilot_submit(
    State(state): State<AppState>,
    Path(code): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    form: Result<Form<WaitlistPost>, FormRejection>,
) -> Response {
    let Some(target) = Target::pilot(code) else {
        return not_found().await;
    };
    let lookup = target.clone();
    match state.db.call(move |conn| lookup.release(conn)).await {
        Ok(Some(_)) => handle_post(&state, target, peer, &headers, form).await,
        Ok(None) => not_found().await,
        Err(error) => {
            tracing::error!(%error, "cannot read the pilot release");
            server_error()
        }
    }
}

/// What storing a sign-up did.
enum Stored {
    /// The lead and its token are stored; the token as hex.
    Token {
        lead_id: i64,
        release_id: i64,
        token: String,
    },
    /// The release stopped being offered between the check and the post; nothing stored.
    Withdrawn,
}

/// The shared part of both posts, once the release was found: the rate limit, the honeypot,
/// the fields, then the lead and the token in one transaction.
async fn handle_post(
    state: &AppState,
    target: Target,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: &HeaderMap,
    form: Result<Form<WaitlistPost>, FormRejection>,
) -> Response {
    // Count every post, decodable or not, before anything else (ruling W7).
    let peer = peer.map(|Extension(ConnectInfo(addr))| addr.ip());
    let client = client_ip(headers, peer).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let allowed = state
        .limits
        .trial_by_ip
        .allow(bucket(client), state.clock.now());

    let post = match form {
        Ok(Form(post)) => post,
        Err(_) => {
            // The rejection text may quote what was posted; log only that decoding failed.
            tracing::warn!("coba gratis form could not be decoded");
            let (alert, status) = refusal(allowed);
            return form_page(state, &target, alert, WaitlistForm::empty(None), status);
        }
    };
    let bot = post.is_bot();
    let input = WaitlistInput::from(post);
    if !allowed {
        tracing::warn!(result = "throttled", "coba gratis post refused");
        let form = typed_form(input, Vec::new());
        return form_page(
            state,
            &target,
            Some(THROTTLED),
            form,
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    if bot {
        tracing::info!("coba gratis honeypot filled; nothing stored");
        return Redirect::to("/").into_response();
    }
    let valid = match lead::validate(&input) {
        Ok(valid) => valid,
        Err(errors) => {
            return form_page(
                state,
                &target,
                None,
                typed_form(input, errors),
                StatusCode::UNPROCESSABLE_ENTITY,
            );
        }
    };

    let now = state.clock.now_utc();
    let pilot = target.is_pilot();
    let stored = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(release) = target.release(&tx)? else {
                return Ok(Stored::Withdrawn);
            };
            let source = match target {
                Target::Publik => valid.source.as_deref(),
                Target::Pilot { .. } => Some(PILOT_SOURCE),
            };
            let lead_id = lead::register_trial(&tx, &valid, source, now)?;
            let token = release::issue_token(&tx, lead_id, release.id, now)?;
            tx.commit()?;
            Ok(Stored::Token {
                lead_id,
                release_id: release.id,
                token,
            })
        })
        .await;
    match stored {
        Ok(Stored::Token {
            lead_id,
            release_id,
            token,
        }) => {
            tracing::info!(lead_id, release_id, pilot, "trial sign-up");
            Redirect::to(&format!("{THANKS_PATH}?unduh={token}")).into_response()
        }
        Ok(Stored::Withdrawn) if pilot => not_found().await,
        Ok(Stored::Withdrawn) => Redirect::to(WAITLIST_ANCHOR).into_response(),
        Err(error) => {
            tracing::error!(%error, "cannot store the trial sign-up");
            server_error()
        }
    }
}

/// The alert and status for a form that could not be decoded: the rate limit's if over it.
fn refusal(allowed: bool) -> (Option<&'static str>, StatusCode) {
    if allowed {
        (None, StatusCode::UNPROCESSABLE_ENTITY)
    } else {
        (Some(THROTTLED), StatusCode::TOO_MANY_REQUESTS)
    }
}

/// The form page for `target` with `form`, answered with `status`.
fn form_page(
    state: &AppState,
    target: &Target,
    alert: Option<&'static str>,
    form: WaitlistForm,
    status: StatusCode,
) -> Response {
    let mut response = render(&CobaGratisTemplate {
        base_url: state.config.base_url.clone(),
        whatsapp_number: state.config.whatsapp_number.clone(),
        action: target.action(),
        pilot: target.is_pilot(),
        alert,
        form,
    });
    if response.status() == StatusCode::OK {
        *response.status_mut() = status;
    }
    if target.is_pilot() {
        private(&mut response);
    }
    response
}

/// Keeps an address with a code or a token out of caches and out of `Referer` headers.
fn private(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

/// The thank-you page's query.
#[derive(Debug, Deserialize)]
pub struct ThanksQuery {
    pub unduh: Option<String>,
}

/// `GET /coba-gratis/terima-kasih?unduh=<token>`: the download button for a token of the
/// right shape; a missing or malformed token goes to the home page. The token is not looked
/// up here: a used or expired one gets the 410 page when the button is pressed.
pub async fn thanks(
    State(state): State<AppState>,
    query: Result<Query<ThanksQuery>, QueryRejection>,
) -> Response {
    let token = query.ok().and_then(|Query(query)| query.unduh);
    let Some(token) = token.filter(|token| release::is_token(token)) else {
        return Redirect::to("/").into_response();
    };
    let mut response = render(&ThanksTemplate {
        token,
        token_hours: release::TOKEN_HOURS,
        whatsapp_number: state.config.whatsapp_number.clone(),
    });
    private(&mut response);
    response
}
