//! HTTP routes.

pub mod admin;
pub mod coba_gratis;
pub mod download;
pub mod licence_api;
pub mod pages;
pub mod rate_limit;
pub mod waitlist;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::routing::{get, post};
use tokio::sync::Semaphore;
use tower_http::services::ServeDir;

use crate::config::Config;
use crate::db::Db;
use crate::signer::Clock;
use licence_api::LicenceApi;
use rate_limit::{MAX_CLIENTS, WindowCounter};

/// Shared state handed to every handler.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: Db,
    /// The licence API's signer, clock and rate limit (ADR-0105).
    pub licence: LicenceApi,
    /// The time every handler reads (never the system clock directly).
    pub clock: Arc<dyn Clock>,
    /// The per-address and per-username limits of the sign-in and the public forms.
    pub limits: Arc<Limits>,
}

/// Failed sign-ins allowed per client address and per username in [`SIGNIN_WINDOW`]
/// (ADR-0124 §4).
pub const SIGNIN_FAILURES: usize = 5;

/// The rolling window of [`SIGNIN_FAILURES`]: fifteen minutes.
pub const SIGNIN_WINDOW: Duration = Duration::from_secs(15 * 60);

/// *Coba Gratis* posts allowed per client address in [`TRIAL_WINDOW`] (ruling W7).
pub const TRIAL_POSTS: usize = 10;

/// The rolling window of [`TRIAL_POSTS`]: ten minutes.
pub const TRIAL_WINDOW: Duration = Duration::from_secs(10 * 60);

/// Sign-in password checks run at once: each Argon2id verify takes about 19 MiB, and the VPS
/// has 1 GB of RAM shared with the licence API (RFC-0008 *Risks*).
pub const SIGNIN_VERIFIES: usize = 2;

/// The in-process counters of the forms' limits. Addresses are counted by
/// [`rate_limit::bucket`]; a username by the SHA-256 of its lower-cased text.
#[derive(Debug)]
pub struct Limits {
    /// Failed sign-ins per client address.
    pub signin_by_ip: WindowCounter<IpAddr>,
    /// Failed sign-ins per username.
    pub signin_by_user: WindowCounter<[u8; 32]>,
    /// *Coba Gratis* posts per client address.
    pub trial_by_ip: WindowCounter<IpAddr>,
    /// The places for a sign-in's password check ([`SIGNIN_VERIFIES`]); a post that finds none
    /// is refused without a check.
    pub signin_verifies: Arc<Semaphore>,
}

impl Default for Limits {
    /// The limits of ADR-0124 §4, ruling W7 and [`SIGNIN_VERIFIES`].
    fn default() -> Limits {
        Limits {
            signin_by_ip: WindowCounter::new(SIGNIN_FAILURES, SIGNIN_WINDOW, MAX_CLIENTS),
            signin_by_user: WindowCounter::new(SIGNIN_FAILURES, SIGNIN_WINDOW, MAX_CLIENTS),
            trial_by_ip: WindowCounter::new(TRIAL_POSTS, TRIAL_WINDOW, MAX_CLIENTS),
            signin_verifies: Arc::new(Semaphore::new(SIGNIN_VERIFIES)),
        }
    }
}

/// Builds the application router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .merge(licence_api::routes(&state))
        .merge(admin::routes())
        .route("/", get(pages::home))
        .route("/privasi", get(pages::privacy))
        .route("/syarat", get(pages::terms))
        .route("/waitlist", post(waitlist::submit))
        .route(waitlist::THANKS_PATH, get(waitlist::thanks))
        .route(
            coba_gratis::PATH,
            get(coba_gratis::page).post(coba_gratis::submit),
        )
        .route(
            "/coba-gratis/pilot/{code}",
            get(coba_gratis::pilot_page).post(coba_gratis::pilot_submit),
        )
        .route(coba_gratis::THANKS_PATH, get(coba_gratis::thanks))
        .route("/unduh/{token}", get(download::download))
        .route("/healthz", get(healthz))
        .nest_service("/static", ServeDir::new("static"))
        .fallback(pages::not_found)
        .with_state(state)
}

/// Liveness check for the reverse proxy and uptime monitoring.
async fn healthz() -> &'static str {
    "ok"
}
