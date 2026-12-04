//! `stb-web` binary: `serve`, the owner's commands `waitlist-export` and `backup`, and the
//! licence server commands `licence-*` (ADR-0105 §6). See [`USAGE`].

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use stb_web::admin_cli::{self, LicenceCommand};
use stb_web::config::{self, Config};
use stb_web::db::Db;
use stb_web::licence::How;
use stb_web::licence::rules::Decision;
use stb_web::signer::{SocketSigner, SystemClock};
use stb_web::web::licence_api::LicenceApi;
use stb_web::web::{AppState, router};
use time::OffsetDateTime;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage: stb-web serve
       stb-web waitlist-export <file.csv>
       stb-web backup <dest.db>
       stb-web licence-create --edition <lite|standard|pro> --store <name> [--buyer <name>]
                              [--whatsapp <no>] [--update-until YYYY-MM-DD]
       stb-web licence-show <key>
       stb-web licence-change <key> [--edition <lite|standard|pro>] [--update-until YYYY-MM-DD]
       stb-web licence-block <key>
       stb-web licence-unblock <key>
       stb-web licence-sign-request <code> <out.lic> [--force]
       stb-web licence-open <file>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["serve"] => {
            init_tracing(false);
            serve()
        }
        ["waitlist-export", file] => {
            init_tracing(true);
            waitlist_export(Path::new(file))
        }
        ["backup", dest] => {
            init_tracing(true);
            backup(Path::new(dest))
        }
        [name, ..] if name.starts_with("licence-") => {
            init_tracing(true);
            licence(&args.iter().map(String::as_str).collect::<Vec<_>>())
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Logs go to stdout for the server, and to stderr for the owner's commands, whose stdout
/// carries only their one-line result.
fn init_tracing(to_stderr: bool) {
    let builder = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()));
    if to_stderr {
        builder.with_writer(std::io::stderr).init();
    } else {
        builder.with_writer(std::io::stdout).init();
    }
}

/// Opens the existing database named by `STB_DATABASE_PATH` (applying migrations) for an owner
/// command; a missing file is an error, never a new empty database.
fn open_database_from_env() -> Result<Db, String> {
    let path = config::database_path_from_env()
        .map_err(|error| format!("cannot read configuration: {error}"))?;
    admin_cli::open_existing_database(&path).map_err(|error| error.to_string())
}

/// `waitlist-export <file.csv>`: prints the row count and file name, never lead data.
fn waitlist_export(file: &Path) -> ExitCode {
    let result = open_database_from_env()
        .and_then(|db| admin_cli::waitlist_export(&db, file).map_err(|error| error.to_string()));
    match result {
        Ok(rows) => {
            println!("exported {rows} rows to {}", file.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `backup <dest.db>`: refuses an existing destination; prints the file name on success.
fn backup(dest: &Path) -> ExitCode {
    let result = open_database_from_env()
        .and_then(|db| admin_cli::backup(&db, dest).map_err(|error| error.to_string()));
    match result {
        Ok(()) => {
            println!("backup written to {}", dest.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// A licence server command (ADR-0105 §6): wrong arguments print the usage with exit 2; a
/// refusal or failure goes to stderr with exit 1. `licence-create` prints only the key on
/// stdout (its description goes to stderr); the others print their result on stdout.
fn licence(args: &[&str]) -> ExitCode {
    let command = match LicenceCommand::parse(args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("error: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run_licence(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_licence(command: LicenceCommand) -> Result<(), String> {
    let now = OffsetDateTime::now_utc();
    // `licence-open` needs only the public key: no database, no signer.
    if let LicenceCommand::Open(file) = &command {
        let public_key = config::licence_public_key_from_env()
            .map_err(|error| format!("cannot read configuration: {error}"))?;
        let text = admin_cli::licence_open(file, &public_key).map_err(|e| e.to_string())?;
        print!("{text}");
        return Ok(());
    }
    // A past update-until is most likely a typo: warn, and go on (ruling Z25).
    let update_until = match &command {
        LicenceCommand::Create(options) => options.update_until,
        LicenceCommand::Change { update_until, .. } => *update_until,
        _ => None,
    };
    if let Some(warning) =
        update_until.and_then(|date| admin_cli::past_update_until_warning(date, now))
    {
        eprintln!("{warning}");
    }
    // The signer's settings are read before anything is opened or written.
    let signer = match &command {
        LicenceCommand::SignRequest { .. } => Some(
            config::signer_from_env()
                .map_err(|error| format!("cannot read configuration: {error}"))?,
        ),
        _ => None,
    };
    let db = open_database_from_env()?;
    let failed = |error: admin_cli::AdminError| error.to_string();
    match command {
        LicenceCommand::Create(options) => {
            let key = admin_cli::new_licence_key().map_err(failed)?;
            let row = admin_cli::licence_create(&db, &options, key, now).map_err(failed)?;
            println!("{}", row.key.as_str());
            eprintln!(
                "created a {} key for {:?}, update until {}",
                row.edition.code(),
                row.store_name,
                row.update_until
            );
        }
        LicenceCommand::Show(key) => {
            print!(
                "{}",
                admin_cli::licence_show(&db, &key, now).map_err(failed)?
            );
        }
        LicenceCommand::Change {
            key,
            edition,
            update_until,
        } => {
            let row =
                admin_cli::licence_change(&db, &key, edition, update_until, now).map_err(failed)?;
            println!(
                "{}: edition {}, update until {}; the store gets the new licence at its next \
                 daily check or 'Perbarui lisensi'",
                row.key.as_str(),
                row.edition.code(),
                row.update_until
            );
        }
        LicenceCommand::Block(key) => {
            let (row, newly) = admin_cli::licence_block(&db, &key, now).map_err(failed)?;
            let at = admin_cli::shown_time(row.blocked_at);
            if newly {
                println!(
                    "{}: blocked at {at}; its PC gets a blocked notice at its next daily check",
                    row.key.as_str()
                );
            } else {
                println!("{}: already blocked at {at}", row.key.as_str());
            }
        }
        LicenceCommand::SignRequest { code, out, force } => {
            let (socket, public_key) = signer.ok_or("the signer's settings were not read")?;
            let signer = SocketSigner::new(&socket);
            let signed =
                admin_cli::licence_sign_request(&db, &signer, &public_key, &code, &out, force, now)
                    .map_err(failed)?;
            println!(
                "licence written to {}: {} act {} ({})",
                out.display(),
                signed.key.as_str(),
                signed.act,
                match (signed.decision, signed.how) {
                    (Decision::SamePc { .. }, _) => "the same PC, nothing counted",
                    (Decision::First, _) => "the first activation, not counted",
                    (_, How::Support) => "a move beyond the limit, as support",
                    _ => "a move, counted",
                }
            );
        }
        LicenceCommand::Unblock(key) => {
            let (row, cleared) = admin_cli::licence_unblock(&db, &key, now).map_err(failed)?;
            match cleared {
                Some(at) => println!(
                    "{}: unblocked (was blocked at {}); its PC, if one is activated, gets a new \
                     licence at its next daily check or 'Perbarui lisensi'",
                    row.key.as_str(),
                    admin_cli::shown_time(Some(at))
                ),
                None => println!("{}: not blocked; nothing changed", row.key.as_str()),
            }
        }
        // Answered above, before the database is opened.
        LicenceCommand::Open(_) => {}
    }
    Ok(())
}

fn serve() -> ExitCode {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "cannot read configuration");
            return ExitCode::FAILURE;
        }
    };

    let db = match Db::open(&config.database_path) {
        Ok(db) => db,
        Err(error) => {
            tracing::error!(%error, path = %config.database_path.display(), "cannot open the database");
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(run(config, db)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "server stopped with an error");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: Config, db: Db) -> std::io::Result<()> {
    let bind = config.bind;
    // The licence key stays with `stb-signer`; the website only asks it over its socket
    // (ADR-0004, ADR-0105 §4). Never a `TestSigner` here (plan 27 ruling Z19).
    let licence = LicenceApi::new(
        Arc::new(SocketSigner::new(&config.signer_socket)),
        Arc::new(SystemClock),
    );
    let state = AppState {
        config: Arc::new(config),
        db,
        licence,
    };
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "listening");
    // The peer address is the licence API's rate-limit client when no proxy names one.
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
}

/// Resolves on Ctrl+C, or on SIGTERM on unix (what systemd sends to stop a service).
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "cannot listen for Ctrl+C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}
