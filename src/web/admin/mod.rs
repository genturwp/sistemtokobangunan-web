//! The back office under `/admin` (RFC-0008 §2, ADR-0124): sign-in and sign-out, the
//! [`AdminSession`] every admin page requires, the CSRF check of every admin `POST`, and the
//! headers of every admin answer (ruling W12).

pub mod rilis;
pub mod signin;

use askama::Template;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};

use super::AppState;
use super::pages::render;
use crate::auth::session::{self, Session};

/// The sign-in page; where a request without a session is sent.
pub const SIGNIN_PATH: &str = "/admin/masuk";

/// Where a sign-in lands, and where `/admin` points.
pub const HOME_PATH: &str = "/admin/prospek";

/// The back office's routes; every answer gets `Cache-Control: no-store`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin", get(|| async { Redirect::to(HOME_PATH) }))
        .route(SIGNIN_PATH, get(signin::form).post(signin::submit))
        .route("/admin/keluar", post(signin::sign_out))
        .route(HOME_PATH, get(prospek))
        // Only the upload raises axum's body limit (RFC-0008 §3).
        .route(
            rilis::PATH,
            get(rilis::page)
                .post(rilis::upload)
                .layer(DefaultBodyLimit::max(rilis::BODY_LIMIT)),
        )
        .route("/admin/rilis/{id}/pilot", post(rilis::pilot))
        .route("/admin/rilis/{id}/publik", post(rilis::publik))
        .route("/admin/rilis/{id}/tarik", post(rilis::tarik))
        .route("/admin/rilis/{id}/hapus", post(rilis::hapus))
        .layer(middleware::map_response(no_store))
}

/// The layer's side of [`with_no_store`].
async fn no_store(response: Response) -> Response {
    with_no_store(response)
}

/// Marks an answer as not to be kept by the browser or any cache.
fn with_no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The signed-in session of a request. Without one, a `GET` is sent to the sign-in page (303)
/// and anything else is refused with 403, before the handler runs.
#[derive(Debug, Clone)]
pub struct AdminSession(pub Session);

impl FromRequestParts<AppState> for AdminSession {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<AdminSession, Response> {
        let refused = || {
            if parts.method == Method::GET || parts.method == Method::HEAD {
                Redirect::to(SIGNIN_PATH).into_response()
            } else {
                StatusCode::FORBIDDEN.into_response()
            }
        };
        let Some(token) = session::cookie_token(&parts.headers) else {
            return Err(refused());
        };
        let now = state.clock.now_utc();
        match state
            .db
            .call(move |conn| session::find(conn, &token, now))
            .await
        {
            Ok(Some(session)) => Ok(AdminSession(session)),
            Ok(None) => Err(refused()),
            Err(error) => {
                tracing::error!(%error, "cannot read the admin session");
                Err(StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
        }
    }
}

/// Whether `posted` is the session's CSRF token, compared in constant time (ADR-0124 §6).
pub fn check_csrf(session: &Session, posted: &str) -> bool {
    session::ct_eq(session.csrf.as_bytes(), posted.as_bytes())
}

/// Renders an admin page with `Cache-Control: no-store` (ruling W12; the template carries the
/// `noindex` meta through `admin/base.html`).
pub fn admin_page(template: impl Template) -> Response {
    with_no_store(render(&template))
}

/// *Prospek* until Task 5 builds it: the admin layout with nothing in it yet.
#[derive(Template)]
#[template(path = "admin/prospek.html")]
pub struct ProspekTemplate {
    pub csrf: String,
}

/// `GET /admin/prospek`.
async fn prospek(AdminSession(session): AdminSession) -> Response {
    admin_page(ProspekTemplate { csrf: session.csrf })
}
