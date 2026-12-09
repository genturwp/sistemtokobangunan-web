//! Sign-in and sign-out (RFC-0008 §2, ADR-0124): a password (Argon2id) and a TOTP code, at
//! most [`SIGNIN_FAILURES`](crate::web::SIGNIN_FAILURES) failures per client address and per
//! username in fifteen minutes, at most [`SIGNIN_VERIFIES`](crate::web::SIGNIN_VERIFIES)
//! password checks at once, one message for every failure, and every sign-in, failure and
//! sign-out in the admin log. A throttled post is not logged.
//!
//! Nothing here logs a password, a code, or a token; a failure logs the username tried, only
//! when it is a valid username (else [`INVALID_USERNAME`]), and the client address (ruling W9).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use askama::Template;
use axum::extract::rejection::FormRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{AppendHeaders, IntoResponse, Redirect, Response};
use axum::{Extension, Form};
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{AdminSession, HOME_PATH, SIGNIN_PATH, admin_page, check_csrf};
use crate::auth::{account, log, password, session, stored_time, totp};
use crate::web::AppState;
use crate::web::rate_limit::{bucket, client_ip};

/// Every failed sign-in shows this, whatever was wrong (ADR-0124 §4).
pub const FAILED: &str = "Nama pengguna, kata sandi, atau kode salah.";

/// Shown while a client address or a username is over the limit (ADR-0124 §4).
pub const THROTTLED: &str = "Terlalu banyak percobaan. Coba lagi nanti.";

/// Logged for a failed sign-in whose username cannot exist (`account::valid_username`), so a
/// password typed into the wrong box never reaches the admin log.
pub const INVALID_USERNAME: &str = "(invalid)";

/// The sign-in page: what was typed as the username (never the password or code) and the
/// message, if any.
#[derive(Template, Default)]
#[template(path = "admin/signin.html")]
pub struct SignInTemplate {
    pub username: String,
    pub error: Option<&'static str>,
}

/// The sign-in form as posted. A missing field reads as empty. No `Debug`: it holds the
/// password and the code.
#[derive(Deserialize)]
pub struct SignInPost {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub code: String,
}

/// A form that carries only the session's CSRF token (sign-out).
#[derive(Deserialize)]
pub struct CsrfPost {
    #[serde(default)]
    pub csrf: String,
}

/// `GET /admin/masuk`: the sign-in form, or *Prospek* for someone already signed in.
pub async fn form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = session::cookie_token(&headers) {
        let now = state.clock.now_utc();
        if let Ok(Some(_)) = state
            .db
            .call(move |conn| session::find(conn, &token, now))
            .await
        {
            return Redirect::to(HOME_PATH).into_response();
        }
    }
    admin_page(SignInTemplate::default())
}

/// `POST /admin/masuk`: signs in with the username, the password and the code.
///
/// One place on each limit is reserved first; over either limit the answer is [`THROTTLED`]
/// (429), the other place is given back, and nothing is checked. Then one of the
/// [`SIGNIN_VERIFIES`](crate::web::SIGNIN_VERIFIES) check places is taken; when none is free
/// the answer is [`THROTTLED`] (429) too, both reserved places are given back, and nothing is
/// checked or logged. Otherwise the password is verified on a blocking thread, holding the
/// check place until the verify ends (a dummy verify for an unknown name, ruling W10),
/// then the code; the code's step is recorded only if it is later than the last one, so a
/// code is never accepted twice, even by two sign-ins at once. A success makes the session and
/// logs `masuk` in one transaction, gives both places back and answers 303 to *Prospek* with the
/// cookie; a failure keeps its places (counted against the address and the username), logs
/// `gagal_masuk`, and shows [`FAILED`] (422). An internal error keeps them too.
pub async fn submit(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    form: Result<Form<SignInPost>, FormRejection>,
) -> Response {
    let Ok(Form(post)) = form else {
        // The rejection text may quote what was posted; log only that decoding failed.
        tracing::warn!("admin sign-in form could not be decoded");
        return page(String::new(), FAILED, StatusCode::UNPROCESSABLE_ENTITY);
    };
    let peer = peer.map(|Extension(ConnectInfo(addr))| addr.ip());
    let client = client_ip(&headers, peer).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let typed = post.username.trim().to_owned();
    // Usernames are lower case (`account::valid_username`); a phone's capital first letter
    // finds the same account and counts against the same limit.
    let username = typed.to_lowercase();
    let ip_key = bucket(client);
    let user_key: [u8; 32] = Sha256::digest(username.as_bytes()).into();

    // Reserve a place on both counters before anything is verified, so concurrent posts cannot
    // all pass a check that is counted only after their verify (ADR-0124 §4). A success gives
    // its places back; a failure keeps them.
    let limits = &state.limits;
    let instant = state.clock.now();
    let ip_ok = limits.signin_by_ip.allow(ip_key, instant);
    let user_ok = limits.signin_by_user.allow(user_key, instant);
    if !(ip_ok && user_ok) {
        if ip_ok {
            limits.signin_by_ip.release(ip_key, instant);
        }
        if user_ok {
            limits.signin_by_user.release(user_key, instant);
        }
        tracing::warn!(result = "throttled", "admin sign-in refused");
        return page(typed, THROTTLED, StatusCode::TOO_MANY_REQUESTS);
    }
    // Each Argon2id verify takes about 19 MiB: without a free place, refuse rather than queue,
    // so a burst of posts from many addresses cannot exhaust the server's memory.
    let Ok(verify_place) = limits.signin_verifies.clone().try_acquire_owned() else {
        limits.signin_by_ip.release(ip_key, instant);
        limits.signin_by_user.release(user_key, instant);
        tracing::warn!(result = "busy", "admin sign-in refused");
        return page(typed, THROTTLED, StatusCode::TOO_MANY_REQUESTS);
    };

    let now = state.clock.now_utc();
    let lookup = username.clone();
    let user = match state
        .db
        .call(move |conn| account::by_name(conn, &lookup))
        .await
    {
        Ok(user) => user,
        Err(error) => {
            tracing::error!(%error, "cannot read the admin account");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let SignInPost { password, code, .. } = post;
    let checked = tokio::task::spawn_blocking(move || {
        // Held until the verify ends, even when the request is dropped meanwhile.
        let _verify_place = verify_place;
        match user {
            Some(user) => {
                let password_ok = password::verify(&user.password_phc, &password);
                let step = totp::verify(
                    &user.totp_secret,
                    &code,
                    now.unix_timestamp(),
                    user.last_totp_step,
                );
                match step {
                    Some(step) if password_ok && !user.disabled => Some((user.id, step)),
                    _ => None,
                }
            }
            None => {
                password::verify_dummy(&password);
                None
            }
        }
    })
    .await;
    let checked = match checked {
        Ok(checked) => checked,
        Err(error) => {
            tracing::error!(%error, "the password check failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let ip = client.to_string();
    let logged_name = if account::valid_username(&username) {
        username.clone()
    } else {
        INVALID_USERNAME.to_owned()
    };
    let outcome = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let at = stored_time(now)?;
            let after = serde_json::json!({ "ip": ip });
            let signed_in = match checked {
                // `false`: a concurrent sign-in used this step (or a later one) first.
                Some((user_id, step)) if account::set_last_step(&tx, user_id, step)? => {
                    let new = session::create(&tx, user_id, now)?;
                    log::write(
                        &tx,
                        &at,
                        Some(user_id),
                        "masuk",
                        &username,
                        None,
                        Some(&after),
                    )?;
                    Some((user_id, new))
                }
                _ => {
                    log::write(
                        &tx,
                        &at,
                        None,
                        "gagal_masuk",
                        &logged_name,
                        None,
                        Some(&after),
                    )?;
                    None
                }
            };
            tx.commit()?;
            Ok(signed_in)
        })
        .await;

    match outcome {
        Ok(Some((user_id, new))) => {
            limits.signin_by_ip.release(ip_key, instant);
            limits.signin_by_user.release(user_key, instant);
            tracing::info!(user_id, "admin signed in");
            (
                AppendHeaders([(header::SET_COOKIE, session::set_cookie(&new.token))]),
                Redirect::to(HOME_PATH),
            )
                .into_response()
        }
        Ok(None) => {
            tracing::warn!(result = "failed", "admin sign-in refused");
            page(typed, FAILED, StatusCode::UNPROCESSABLE_ENTITY)
        }
        Err(error) => {
            tracing::error!(%error, "cannot record the admin sign-in");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `POST /admin/keluar`: ends the session, logs `keluar`, clears the cookie and sends the
/// browser to the sign-in page. Without the session's CSRF token: 403 and nothing changes.
pub async fn sign_out(
    State(state): State<AppState>,
    AdminSession(session): AdminSession,
    form: Result<Form<CsrfPost>, FormRejection>,
) -> Response {
    let posted = form.map(|Form(post)| post.csrf).unwrap_or_default();
    if !check_csrf(&session, &posted) {
        tracing::warn!(
            user_id = session.user_id,
            "admin POST without its CSRF token"
        );
        return StatusCode::FORBIDDEN.into_response();
    }
    let now = state.clock.now_utc();
    let user_id = session.user_id;
    let result = state
        .db
        .call(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            session::end(&tx, session.id)?;
            log::write(
                &tx,
                &stored_time(now)?,
                Some(session.user_id),
                "keluar",
                &session.username,
                None,
                None,
            )?;
            tx.commit()
        })
        .await;
    match result {
        Ok(()) => {
            tracing::info!(user_id, "admin signed out");
            (
                AppendHeaders([(header::SET_COOKIE, session::clear_cookie())]),
                Redirect::to(SIGNIN_PATH),
            )
                .into_response()
        }
        Err(error) => {
            tracing::error!(%error, "cannot end the admin session");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The sign-in page with `username` kept and `message`, answered with `status`.
fn page(username: String, message: &'static str, status: StatusCode) -> Response {
    let mut response = admin_page(SignInTemplate {
        username,
        error: Some(message),
    });
    if response.status() == StatusCode::OK {
        *response.status_mut() = status;
    }
    response
}
