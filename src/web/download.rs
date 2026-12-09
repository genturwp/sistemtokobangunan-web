//! The one-time download `/unduh/<token>` (RFC-0008 §3, ADR-0125 §6, ruling W5 and W6).
//!
//! A usable token (unused, under 24 hours, its release *Pilot* or *Publik*) is spent only once
//! the installer is found on disk: the token is marked used, the release's count raised and
//! the lead's `last_download_at` set in one transaction, then the file is served by
//! tower-http's `ServeFile` as `SistemTokoBangunan-Setup-<version>.exe`. A used, expired or
//! withdrawn token gets the 410 page. A `HEAD` is answered without spending the token. The
//! token is never logged.

use askama::Template;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tower_http::services::ServeFile;

use super::AppState;
use super::pages::{not_found, render};
use crate::release;

/// The 410 page's message (ruling W5).
pub const GONE: &str = "Tautan unduhan ini sudah dipakai atau sudah tidak berlaku.";

/// The installer's media type (ruling W6).
pub const EXE_TYPE: &str = "application/vnd.microsoft.portable-executable";

/// The page for a used, expired or withdrawn token.
#[derive(Template)]
#[template(path = "download_gone.html")]
pub struct DownloadGoneTemplate {
    pub message: &'static str,
    /// Whether a *Publik* release exists, so the public form can give a new link.
    pub publik: bool,
    pub whatsapp_number: String,
}

/// `GET /unduh/{token}`.
pub async fn download(
    State(state): State<AppState>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let now = state.clock.now_utc();
    let found = match state
        .db
        .call(move |conn| release::usable_token(conn, &token, now))
        .await
    {
        Ok(found) => found,
        Err(error) => {
            tracing::error!(%error, "cannot read the download token");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let Some((token_id, release, lead_id)) = found else {
        return gone(&state).await;
    };

    let path = release::file_path(&state.config.releases_dir, release.id);
    match tokio::fs::metadata(&path).await {
        Ok(metadata) if metadata.is_file() => {}
        _ => {
            // The token stays usable: the owner can upload the file again.
            tracing::error!(release_id = release.id, path = %path.display(), "installer file missing");
            return not_found().await;
        }
    }

    let release_id = release.id;
    // A HEAD (a link checker, a download manager probing) answers the headers without
    // spending the token.
    if request.method() == Method::HEAD {
        return serve(&path, request, &release.version).await;
    }
    let redeemed = state
        .db
        .call(move |conn| release::redeem(conn, token_id, release_id, lead_id, now))
        .await;
    match redeemed {
        Ok(true) => {}
        Ok(false) => return gone(&state).await,
        Err(error) => {
            tracing::error!(%error, "cannot spend the download token");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    tracing::info!(release_id, "installer downloaded");
    serve(&path, request, &release.version).await
}

/// The installer at `path` through `ServeFile` (ranges, `HEAD`), named for `version`.
async fn serve(path: &std::path::Path, request: Request, version: &str) -> Response {
    match ServeFile::new(path).try_call(request).await {
        Ok(response) => with_download_headers(response.map(Body::new), version),
        Err(error) => {
            tracing::error!(%error, "cannot serve the installer");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Names the file and its type over what `ServeFile` guessed, and keeps the answer out of
/// caches (the address is a one-time token).
fn with_download_headers(mut response: Response, version: &str) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(EXE_TYPE));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // The version passed `release::valid_version`: ASCII letters, digits, `.` and `-` only.
    match HeaderValue::from_str(&format!(
        "attachment; filename=\"SistemTokoBangunan-Setup-{version}.exe\""
    )) {
        Ok(value) => {
            headers.insert(header::CONTENT_DISPOSITION, value);
        }
        Err(error) => tracing::error!(%error, "cannot name the installer download"),
    }
    response
}

/// The 410 page: to the public form only while a *Publik* release exists, always to WhatsApp.
async fn gone(state: &AppState) -> Response {
    let publik = match state.db.call(|conn| release::publik(conn)).await {
        Ok(publik) => publik.is_some(),
        Err(error) => {
            tracing::error!(%error, "cannot read the public release");
            false
        }
    };
    let mut response = render(&DownloadGoneTemplate {
        message: GONE,
        publik,
        whatsapp_number: state.config.whatsapp_number.clone(),
    });
    if response.status() == StatusCode::OK {
        *response.status_mut() = StatusCode::GONE;
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
